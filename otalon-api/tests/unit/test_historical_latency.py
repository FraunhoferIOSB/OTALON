"""Deterministic SQL-shape tests for bounded historical selector latency."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pandas as pd
import psycopg2.extensions
import psycopg2.extras

from otalon_api.api.schemas.timeseries import SelectorPageRequest
from otalon_api.domain.netcap.models import proto_series_hash
from otalon_api.domain.netcap.proto_resolver import ProtoHashResolver
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.selector_source_population import SourceSelectorPopulation, _Call

PROTOCOL = "Ethernet:IPv4:TCP"
MAC = "a0:00:00:00:00:01"


class _FakeInfluxClient:
    """Records emitted SQL and replies with a fixed DataFrame."""

    def __init__(self, frame: pd.DataFrame) -> None:
        self.frame = frame
        self.queries: list[str] = []

    def query(self, query: str, database: str | None = None) -> Any:
        self.queries.append(query)
        return SimpleNamespace(to_pandas=lambda: self.frame)


def _influx(frame: pd.DataFrame) -> tuple[InfluxRepository, _FakeInfluxClient]:
    repo = InfluxRepository.__new__(InfluxRepository)
    repo.database = "test"
    client = _FakeInfluxClient(frame)
    repo._client = client
    return repo, client


def test_proto_needle_is_filtered_in_sql_and_unknown_hash_reads_full_vocabulary() -> None:
    repo, client = _influx(pd.DataFrame({"protocol": [PROTOCOL]}))
    resolver = ProtoHashResolver(repo)

    assert resolver.matching_hashes("TCP") == [proto_series_hash(PROTOCOL)]

    needle_sql = client.queries[0]
    lowered = needle_sql.lower()
    assert "where" in lowered and "tcp" in lowered
    # The literal-substring predicate must precede DISTINCT's result being returned,
    # i.e. it is part of the emitted statement rather than a post-filter.
    assert lowered.index("where") < lowered.index("tcp")

    before = len(client.queries)
    assert resolver.resolve_many(["123456789"]) == ["123456789"]
    # A partial (needle-filtered) vocabulary is never complete: a full read must follow.
    assert len(client.queries) > before
    assert "where" not in client.queries[-1].lower()


def test_bounded_series_query_filters_upstream_and_before_no_bounds_grouping() -> None:
    repo = PostgresRepository.__new__(PostgresRepository)
    captured: list[tuple[str, dict[str, Any]]] = []

    def execute(sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        captured.append((sql, params))
        return [{"total": 0, "items": []}]

    repo._execute_query = execute  # type: ignore[method-assign]

    result = repo.query_bounded_series_view(
        modules=["conn"],
        window_from=None,
        window_to=None,
        feature_map={},
        query="needle",
        protocol_hashes=[],
        states=None,
        view="page",
    )

    assert result == {"total": 0, "items": []}
    sql, params = captured[0]
    assert params["query"] == "needle"
    upstream = sql[: sql.index("), violation_features AS (")]
    assert "%(query)s" in upstream

    no_bounds_start = sql.index("), no_bounds_aggregate AS (")
    no_bounds = sql[no_bounds_start : sql.index("GROUP BY", no_bounds_start)]
    assert "%(query)s" in no_bounds


class _TopologyLog:
    def __init__(self, total: int) -> None:
        self.total = total
        self.served = 0
        self.executions: list[tuple[str | None, str, Any]] = []
        self.fetch_sizes: list[int] = []
        self.named: list[str] = []
        self.closed_named: list[str] = []


class _FakeCursor:
    """Minimal cursor double; ``name`` is recorded by the connection, not assumed on real wrappers."""

    def __init__(self, log: _TopologyLog, name: str | None) -> None:
        self.log = log
        self.cursor_name = name
        self.closed = False

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def execute(self, query: str, params: Any = None) -> None:
        self.log.executions.append((self.cursor_name, str(query), params))

    def fetchmany(self, size: int) -> list[dict[str, Any]]:
        self.log.fetch_sizes.append(size)
        start = self.log.served
        rows = [{"id": value} for value in range(start + 1, min(start + size, self.log.total) + 1)]
        self.log.served += len(rows)
        return rows

    def fetchall(self) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        if self.cursor_name is not None and not self.closed:
            self.log.closed_named.append(self.cursor_name)
        self.closed = True


class _FakeConnection:
    def __init__(self, log: _TopologyLog) -> None:
        self.log = log

    def cursor(self, name: str | None = None, **_kwargs: Any) -> _FakeCursor:
        if name is not None:
            self.log.named.append(name)
        return _FakeCursor(self.log, name)


def _topology_repo(log: _TopologyLog, connection_type: type[_FakeConnection] = _FakeConnection) -> PostgresRepository:
    from contextlib import contextmanager

    repo = PostgresRepository.__new__(PostgresRepository)

    @contextmanager
    def connection() -> Any:
        yield connection_type(log)

    repo.connection = connection  # type: ignore[method-assign]
    return repo


def test_topology_candidates_run_one_scoped_union_statement_through_one_named_cursor() -> None:
    log = _TopologyLog(total=600)
    repo = _topology_repo(log)
    ips = [f"10.0.{index // 250}.{index % 250 + 1}" for index in range(300)]
    macs = [f"02:00:00:00:{index // 250:02x}:{index % 250:02x}" for index in range(260)]

    batches = list(repo.iter_topology_candidate_devices(ips, macs))

    assert [len(rows) for rows, _interfaces in batches] == [250, 250, 100]
    candidate = [entry for entry in log.executions if "FROM devices d WHERE d.id IN (" in entry[1]]
    # 560 keys > 250, yet exactly one candidate statement: no per-chunk repetition.
    assert len(candidate) == 1
    name, statement, params = candidate[0]
    assert name is not None and log.named == [name]
    # One membership semijoin: no UNNEST key joins and no UNION expansion.
    assert "unnest(" not in statement and "UNION" not in statement and "JOIN" not in statement
    assert statement.count("= ANY(%s::text[])") == 2
    assert "ORDER BY d.id ASC" in statement and "LIMIT" not in statement
    assert "EXISTS (SELECT 1 FROM network_interfaces" not in statement
    assert sorted(len(value) for value in params) == [260, 300]
    # Row fetches are bounded to 250; interface batches use ordinary (unnamed) cursors.
    assert log.fetch_sizes and set(log.fetch_sizes) == {250}
    interface_reads = [entry for entry in log.executions if "FROM network_interfaces WHERE device_id" in entry[1]]
    assert interface_reads and all(entry[0] is None for entry in interface_reads)
    assert log.closed_named == [name]


def test_topology_candidate_early_close_closes_named_cursor() -> None:
    log = _TopologyLog(total=600)
    repo = _topology_repo(log)
    iterator = repo.iter_topology_candidate_devices(["10.0.0.1"], [])

    first_rows, _interfaces = next(iterator)
    assert len(first_rows) == 250
    assert log.closed_named == []
    iterator.close()

    assert log.closed_named == log.named and len(log.named) == 1
    assert log.served == 250


_IP_EXPR = (
    "(CASE WHEN masklen(ni.ipv4_address) = 32 THEN host(ni.ipv4_address) "
    "ELSE ni.ipv4_address::text END) = ANY(%s::text[])"
)
_MAC_EXPR = (
    "lower(replace(regexp_replace(COALESCE(ni.mac_address, ''), "
    "'^[[:space:]]+|[[:space:]]+$', '', 'g'), '-', ':')) = ANY(%s::text[])"
)
_SEMIJOIN_HEAD = "SELECT d.* FROM devices d WHERE d.id IN (SELECT ni.device_id FROM network_interfaces ni WHERE "
_SEMIJOIN_TAIL = ") ORDER BY d.id ASC"


def _candidate_statement(log: _TopologyLog) -> tuple[str | None, str, Any]:
    candidate = [entry for entry in log.executions if entry[1].startswith("SELECT d.* FROM devices d")]
    assert len(candidate) == 1
    return candidate[0]


def test_topology_candidate_ip_only_uses_single_membership_semijoin_with_exact_ip_expression() -> None:
    log = _TopologyLog(total=3)
    repo = _topology_repo(log)

    # Duplicates collapse and empty keys drop; sorted; IPs are NOT stripped (unchanged rule).
    list(repo.iter_topology_candidate_devices(["10.0.0.2", "10.0.0.1", "10.0.0.2", ""], []))

    _name, statement, params = _candidate_statement(log)
    assert statement == _SEMIJOIN_HEAD + _IP_EXPR + _SEMIJOIN_TAIL
    assert "lower(" not in statement and " OR " not in statement
    assert params == (["10.0.0.1", "10.0.0.2"],)


def test_topology_candidate_mac_only_normalizes_trim_case_dash_and_drops_blank_keys() -> None:
    log = _TopologyLog(total=3)
    repo = _topology_repo(log)

    raw_macs: list[Any] = [" AA-BB-CC-00-00-02 ", "aa:bb:cc:00:00:01", "AA:BB:CC:00:00:01", "", "   ", None]
    list(repo.iter_topology_candidate_devices([], raw_macs))

    _name, statement, params = _candidate_statement(log)
    assert statement == _SEMIJOIN_HEAD + _MAC_EXPR + _SEMIJOIN_TAIL
    assert "host(" not in statement and " OR " not in statement
    assert params == (["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"],)


def test_topology_candidate_combined_keys_share_one_semijoin_ip_then_mac_params() -> None:
    log = _TopologyLog(total=3)
    repo = _topology_repo(log)

    list(repo.iter_topology_candidate_devices(["10.0.0.1"], ["AA-BB-CC-00-00-01"]))

    _name, statement, params = _candidate_statement(log)
    assert statement == _SEMIJOIN_HEAD + _IP_EXPR + " OR " + _MAC_EXPR + _SEMIJOIN_TAIL
    assert statement.count("network_interfaces") == 1 and statement.count("devices") == 1
    assert statement.count("%s") == 2
    assert params == (["10.0.0.1"], ["aa:bb:cc:00:00:01"])


def test_topology_candidate_without_usable_keys_opens_no_connection_or_statement() -> None:
    log = _TopologyLog(total=3)
    repo = _topology_repo(log)

    assert list(repo.iter_topology_candidate_devices([], [])) == []
    assert list(repo.iter_topology_candidate_devices([""], ["", "  "])) == []

    assert log.executions == [] and log.named == [] and log.fetch_sizes == []


class _ScriptedLog(_TopologyLog):
    def __init__(self, total: int, *, fail_interfaces: bool = False, fail_candidate: bool = False) -> None:
        super().__init__(total)
        self.fail_interfaces = fail_interfaces
        self.fail_candidate = fail_candidate


class _ScriptedCursor(_FakeCursor):
    def execute(self, query: str, params: Any = None) -> None:
        super().execute(query, params)
        log = self.log
        assert isinstance(log, _ScriptedLog)
        if log.fail_candidate and self.cursor_name is not None:
            raise RuntimeError("candidate statement failed")
        if log.fail_interfaces and "FROM network_interfaces WHERE device_id" in str(query):
            raise RuntimeError("interface read failed")


class _ScriptedConnection(_FakeConnection):
    def cursor(self, name: str | None = None, **_kwargs: Any) -> _FakeCursor:
        if name is not None:
            self.log.named.append(name)
        return _ScriptedCursor(self.log, name)


def test_topology_candidate_batches_keep_id_order_no_duplicates_and_ordered_interface_hydration() -> None:
    log = _TopologyLog(total=520)
    repo = _topology_repo(log)

    batches = list(repo.iter_topology_candidate_devices(["10.0.0.1"], ["aa:bb:cc:00:00:01"]))

    ids = [row["id"] for rows, _interfaces in batches for row in rows]
    assert ids == list(range(1, 521)) and len(ids) == len(set(ids))
    assert [len(rows) for rows, _interfaces in batches] == [250, 250, 20]

    statements = [(name, str(sql)) for name, sql, _params in log.executions]
    assert statements[0] == (None, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    assert statements[1][0] is not None and statements[1][1].startswith("SELECT d.* FROM devices d")
    hydration = [(name, sql) for name, sql in statements[2:]]
    assert all(name is None for name, _sql in hydration)
    # Per batch: savepoint, ordered interface read for exactly that batch's ids, release.
    marker = "FROM network_interfaces WHERE device_id = ANY(%s) ORDER BY device_id ASC, id ASC"
    assert [sql for _name, sql in hydration if marker in sql] == [hydration[1][1]] * 3
    assert [sql for _name, sql in hydration if "SAVEPOINT" in sql] == [
        "SAVEPOINT topology_interfaces",
        "RELEASE SAVEPOINT topology_interfaces",
    ] * 3
    interface_params = [params for _name, sql, params in log.executions if marker in sql]
    assert interface_params == [
        (list(range(1, 251)),),
        (list(range(251, 501)),),
        (list(range(501, 521)),),
    ]
    for rows, interfaces in batches:
        assert list(interfaces) == [row["id"] for row in rows]
    assert log.fetch_sizes and set(log.fetch_sizes) == {250}


def test_topology_candidate_interface_failure_recovers_via_savepoint_and_keeps_device_rows() -> None:
    log = _ScriptedLog(total=300, fail_interfaces=True)
    repo = _topology_repo(log, _ScriptedConnection)

    batches = list(repo.iter_topology_candidate_devices(["10.0.0.1"], []))

    assert [len(rows) for rows, _interfaces in batches] == [250, 50]
    assert all(interfaces == {} for _rows, interfaces in batches)
    sequence = [sql for name, sql, _params in log.executions if name is None and "network_interfaces" not in sql]
    assert sequence == [
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
        "SAVEPOINT topology_interfaces",
        "ROLLBACK TO SAVEPOINT topology_interfaces",
        "RELEASE SAVEPOINT topology_interfaces",
        "SAVEPOINT topology_interfaces",
        "ROLLBACK TO SAVEPOINT topology_interfaces",
        "RELEASE SAVEPOINT topology_interfaces",
    ]
    assert log.closed_named == log.named and len(log.named) == 1


def test_topology_candidate_statement_failure_propagates_and_closes_named_cursor() -> None:
    log = _ScriptedLog(total=10, fail_candidate=True)
    repo = _topology_repo(log, _ScriptedConnection)

    try:
        list(repo.iter_topology_candidate_devices(["10.0.0.1"], []))
    except RuntimeError as exc:
        assert str(exc) == "candidate statement failed"
    else:  # pragma: no cover - the failure must surface to the service's stream handler
        raise AssertionError("candidate statement failure was swallowed")

    assert log.closed_named == log.named and len(log.named) == 1
    assert log.fetch_sizes == []


_JOINED_HEAD = (
    "SELECT d.id, d.vendor, d.device_family, d.device_type, d.device_role, d.description, "
    "i.id AS interface_id, i.mac_address, i.ipv4_address, i.ipv6_address, i.subnet, i.last_scan_at, "
    "i.notes, i.source FROM devices d LEFT JOIN network_interfaces i ON i.device_id = d.id "
    "WHERE d.id IN (SELECT ni.device_id FROM network_interfaces ni WHERE "
)
_JOINED_TAIL = ") ORDER BY d.id ASC, i.id ASC"
_SET_SNAPSHOT = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
_STREAM_SAVEPOINT = "SAVEPOINT topology_candidate_stream"
_STREAM_ROLLBACK = "ROLLBACK TO SAVEPOINT topology_candidate_stream"
_STREAM_RELEASE = "RELEASE SAVEPOINT topology_candidate_stream"
_DEVICE_FIELDS = ("id", "vendor", "device_family", "device_type", "device_role", "description")
_INTERFACE_FIELDS = (
    "id",
    "device_id",
    "mac_address",
    "ipv4_address",
    "ipv6_address",
    "subnet",
    "last_scan_at",
    "notes",
    "source",
)
_TEST_FETCH_ROWS = 7


class _JoinedDataset:
    """Synthetic inventory: device id -> interface count, with deterministic ordering traps."""

    def __init__(self, interface_counts: dict[int, int]) -> None:
        self.devices: dict[int, dict[str, Any]] = {}
        self.interfaces: list[dict[str, Any]] = []
        for device_id, count in sorted(interface_counts.items()):
            self.devices[device_id] = {
                **{field: f"{field}-{device_id}" for field in _DEVICE_FIELDS},
                "id": device_id,
                "unused_wide_column": "x" * 16,
            }
            # Stored in DESCENDING interface-id order so only the ordering contract can fix it.
            for index in reversed(range(count)):
                self.interfaces.append(
                    {
                        "id": 100_000 + device_id * 10 + index,
                        "device_id": device_id,
                        "mac_address": f"02:00:00:{device_id // 256:02x}:{device_id % 256:02x}:{index:02x}",
                        "ipv4_address": f"10.{device_id // 256}.{device_id % 256}.{index + 1}",
                        "ipv6_address": None,
                        "subnet": "10.0.0.0/8",
                        "last_scan_at": None,
                        "notes": f"note-{index}",
                        "source": "scan",
                    }
                )

    def narrow(self, device_id: int) -> dict[str, Any]:
        return {field: self.devices[device_id][field] for field in _DEVICE_FIELDS}

    def interfaces_for(self, device_id: int) -> list[dict[str, Any]]:
        return sorted((dict(row) for row in self.interfaces if row["device_id"] == device_id), key=lambda r: r["id"])

    def joined_tuples(self, candidates: list[int]) -> list[tuple[Any, ...]]:
        """What the DB returns for the joined statement: ORDER BY d.id, i.id; LEFT JOIN pads with NULLs."""
        rows: list[tuple[Any, ...]] = []
        for device_id in sorted(candidates):
            device = tuple(self.devices[device_id][field] for field in _DEVICE_FIELDS)
            interfaces = self.interfaces_for(device_id)
            if not interfaces:
                rows.append(device + (None,) * 8)
            for interface in interfaces:
                rows.append(device + tuple(interface[field] for field in _INTERFACE_FIELDS if field != "device_id"))
        return rows

    def expected_batches(self, candidates: list[int]) -> list[tuple[list[dict[str, Any]], dict[int, Any]]]:
        ordered = sorted(candidates)
        return [
            (
                [self.narrow(device_id) for device_id in ordered[start : start + 250]],
                {device_id: self.interfaces_for(device_id) for device_id in ordered[start : start + 250]},
            )
            for start in range(0, len(ordered), 250)
        ]

    def row_count(self, device_ids: list[int]) -> int:
        return sum(max(len(self.interfaces_for(device_id)), 1) for device_id in device_ids)


class _JoinedLog(_TopologyLog):
    def __init__(
        self,
        dataset: _JoinedDataset,
        candidates: list[int],
        *,
        fail_execute: bool = False,
        fail_fetch_at: int | None = None,
        fail_interfaces: bool = False,
    ) -> None:
        super().__init__(total=0)
        self.dataset = dataset
        self.candidates = sorted(candidates)
        self.fail_execute = fail_execute
        self.fail_fetch_at = fail_fetch_at
        self.fail_interfaces = fail_interfaces
        self.cursor_kwargs: list[tuple[str | None, dict[str, Any]]] = []
        self.joined_fetches = 0


class _JoinedCursor(_FakeCursor):
    def __init__(self, log: _JoinedLog, name: str | None) -> None:
        super().__init__(log, name)
        self.jlog = log
        self.joined = False
        self.pending: list[Any] = []

    def execute(self, query: str, params: Any = None) -> None:
        super().execute(query, params)
        sql = str(query)
        log = self.jlog
        if self.cursor_name is not None:
            self.joined = sql.startswith("SELECT d.id, d.vendor")
            if self.joined:
                if log.fail_execute:
                    raise RuntimeError("joined statement failed")
                self.pending = log.dataset.joined_tuples(log.candidates)
            else:
                self.pending = [dict(log.dataset.devices[device_id]) for device_id in log.candidates]
        elif "FROM network_interfaces WHERE device_id" in sql:
            if log.fail_interfaces:
                raise RuntimeError("interface read failed")
            self.pending = [row for device_id in params[0] for row in log.dataset.interfaces_for(device_id)]

    def fetchmany(self, size: int) -> list[Any]:
        self.jlog.fetch_sizes.append(size)
        if self.joined:
            self.jlog.joined_fetches += 1
            if self.jlog.fail_fetch_at == self.jlog.joined_fetches:
                raise RuntimeError("joined fetch failed")
        rows, self.pending = self.pending[:size], self.pending[size:]
        self.jlog.served += len(rows)
        return rows

    def fetchall(self) -> list[Any]:
        rows, self.pending = self.pending, []
        return rows


class _JoinedConnection(_FakeConnection):
    def cursor(self, name: str | None = None, **kwargs: Any) -> _FakeCursor:
        assert isinstance(self.log, _JoinedLog)
        self.log.cursor_kwargs.append((name, kwargs))
        if name is not None:
            self.log.named.append(name)
        return _JoinedCursor(self.log, name)


def _boundary_dataset() -> tuple[_JoinedDataset, list[int]]:
    counts = {device_id: 0 if device_id % 4 == 0 else 1 + device_id % 3 for device_id in range(1, 521)}
    # Multi-interface devices sit exactly on the 250-device batch boundaries.
    counts.update({249: 2, 250: 4, 251: 2, 500: 3, 501: 2})
    dataset = _JoinedDataset(counts)
    return dataset, list(range(1, 521))


def _joined_repo(
    dataset: _JoinedDataset, candidates: list[int], monkeypatch: Any, **failures: Any
) -> tuple[PostgresRepository, _JoinedLog]:
    monkeypatch.setattr(PostgresRepository, "_TOPOLOGY_JOINED_FETCH_ROWS", _TEST_FETCH_ROWS)
    log = _JoinedLog(dataset, candidates, **failures)
    return _topology_repo(log, _JoinedConnection), log


def _narrow(repo: PostgresRepository, ips: Any = ("10.0.0.1",), macs: Any = ()) -> Any:
    return repo.iter_topology_candidate_devices(list(ips), list(macs), narrow_projection=True)


def _project(batches: Any) -> list[tuple[list[dict[str, Any]], dict[int, Any]]]:
    """Reduce yielded batches to the consumer-visible projection (fields the service reads)."""
    return [
        (
            [{field: row[field] for field in _DEVICE_FIELDS} for row in rows],
            {device_id: [dict(item) for item in items] for device_id, items in interfaces.items()},
        )
        for rows, interfaces in batches
    ]


def test_narrow_projection_uses_one_tuple_named_cursor_with_exact_left_join_statement(monkeypatch: Any) -> None:
    dataset = _JoinedDataset({1: 2, 2: 0, 3: 1})
    repo, log = _joined_repo(dataset, [1, 2, 3], monkeypatch)

    list(_narrow(repo, ["10.0.0.2", "10.0.0.1", ""], ["AA-BB-CC-00-00-01"]))

    named = [entry for entry in log.executions if entry[0] is not None]
    assert len(named) == 1
    name, statement, params = named[0]
    assert statement == _JOINED_HEAD + _IP_EXPR + " OR " + _MAC_EXPR + _JOINED_TAIL
    assert "LIMIT" not in statement and "UNION" not in statement and "d.*" not in statement
    assert params == (["10.0.0.1", "10.0.0.2"], ["aa:bb:cc:00:00:01"])
    # The streaming cursor is a plain tuple cursor (no RealDictCursor row-dict overhead).
    assert [kwargs for cursor_name, kwargs in log.cursor_kwargs if cursor_name == name] == [
        {"cursor_factory": psycopg2.extensions.cursor}
    ]
    assert log.named == [name] and log.closed_named == [name]
    assert set(log.fetch_sizes) == {_TEST_FETCH_ROWS}


def test_narrow_projection_keeps_multi_interface_devices_whole_across_fetch_and_batch_boundaries(
    monkeypatch: Any,
) -> None:
    dataset, candidates = _boundary_dataset()
    tuples = dataset.joined_tuples(candidates)
    # Fixture self-check: some fetch boundary really lands inside one device's interface group,
    # and the 250/500 device batch boundaries sit on multi-interface devices.
    assert [i for i in range(_TEST_FETCH_ROWS, len(tuples), _TEST_FETCH_ROWS) if tuples[i][0] == tuples[i - 1][0]]
    assert all(len(dataset.interfaces_for(device_id)) > 1 for device_id in (250, 500))
    assert any(not dataset.interfaces_for(device_id) for device_id in candidates)
    # fail_interfaces proves the joined path performs no separate hydration read at all.
    repo, log = _joined_repo(dataset, candidates, monkeypatch, fail_interfaces=True)

    batches = list(_narrow(repo))

    assert [len(rows) for rows, _interfaces in batches] == [250, 250, 20]
    assert _project(batches) == dataset.expected_batches(candidates)
    ids = [row["id"] for rows, _interfaces in batches for row in rows]
    assert ids == candidates and len(ids) == len(set(ids))
    for rows, interfaces in batches:
        assert list(interfaces) == [row["id"] for row in rows]  # every device keyed, no-interface -> []
        assert all(set(row) == set(_DEVICE_FIELDS) for row in rows)
        for items in interfaces.values():
            assert [item["id"] for item in items] == sorted(item["id"] for item in items)
            assert all(set(item) == set(_INTERFACE_FIELDS) for item in items)
    assert log.fetch_sizes and set(log.fetch_sizes) == {_TEST_FETCH_ROWS}
    plain = [sql for name, sql, _params in log.executions if name is None]
    assert plain == [_SET_SNAPSHOT, _STREAM_SAVEPOINT, _STREAM_RELEASE]
    assert log.closed_named == log.named and len(log.named) == 1


def test_narrow_projection_matches_legacy_full_row_oracle_on_same_snapshot(monkeypatch: Any) -> None:
    dataset, candidates = _boundary_dataset()
    repo, log = _joined_repo(dataset, candidates, monkeypatch)
    legacy_repo, legacy_log = _joined_repo(dataset, candidates, monkeypatch)

    narrow = list(_narrow(repo))
    legacy = list(legacy_repo.iter_topology_candidate_devices(["10.0.0.1"], []))

    assert any(row["unused_wide_column"] for rows, _interfaces in legacy for row in rows)
    assert _project(narrow) == _project(legacy) == dataset.expected_batches(candidates)
    assert all(not name or "FROM devices d WHERE" in sql for name, sql, _p in legacy_log.executions if name)
    assert not [e for e in log.executions if "FROM network_interfaces WHERE device_id" in e[1]]


def test_default_call_keeps_legacy_full_row_statement_and_hydration(monkeypatch: Any) -> None:
    dataset = _JoinedDataset({1: 2, 2: 1})
    repo, log = _joined_repo(dataset, [1, 2], monkeypatch)

    batches = list(repo.iter_topology_candidate_devices(["10.0.0.1"], []))

    named = [entry for entry in log.executions if entry[0] is not None]
    assert [entry[1] for entry in named] == [_SEMIJOIN_HEAD + _IP_EXPR + _SEMIJOIN_TAIL]
    legacy_kwargs = [kwargs for cursor_name, kwargs in log.cursor_kwargs if cursor_name]
    assert legacy_kwargs == [{"cursor_factory": psycopg2.extras.RealDictCursor}]
    assert _STREAM_SAVEPOINT not in [entry[1] for entry in log.executions]
    assert batches[0][0][0]["unused_wide_column"] == "x" * 16
    assert [interface["id"] for interface in batches[0][1][1]] == sorted(i["id"] for i in dataset.interfaces_for(1))


def test_narrow_projection_without_usable_keys_opens_no_connection_or_statement(monkeypatch: Any) -> None:
    repo, log = _joined_repo(_JoinedDataset({1: 1}), [1], monkeypatch)

    assert list(_narrow(repo, [], [])) == []
    assert list(_narrow(repo, [""], ["", "  "])) == []

    assert log.executions == [] and log.named == [] and log.cursor_kwargs == []


def test_narrow_projection_early_close_closes_named_cursor_without_reading_ahead(monkeypatch: Any) -> None:
    dataset, candidates = _boundary_dataset()
    repo, log = _joined_repo(dataset, candidates, monkeypatch)
    iterator = _narrow(repo)

    first_rows, _interfaces = next(iterator)
    assert len(first_rows) == 250
    assert log.closed_named == []
    iterator.close()

    assert log.closed_named == log.named and len(log.named) == 1
    needed_rows = dataset.row_count(candidates[:250]) + 1  # group 250 closes on device 251's first row
    assert log.joined_fetches == -(-needed_rows // _TEST_FETCH_ROWS)


def _plain_statements(log: _JoinedLog) -> list[str]:
    return [sql for name, sql, _params in log.executions if name is None and "network_interfaces" not in sql]


def _assert_legacy_fallback(dataset: _JoinedDataset, log: _JoinedLog, batches: Any) -> None:
    assert _project(batches) == dataset.expected_batches(log.candidates)
    assert _plain_statements(log) == [
        _SET_SNAPSHOT,
        _STREAM_SAVEPOINT,
        _STREAM_ROLLBACK,
        _STREAM_RELEASE,
        "SAVEPOINT topology_interfaces",
        "RELEASE SAVEPOINT topology_interfaces",
    ]
    named = [entry[1] for entry in log.executions if entry[0] is not None]
    assert named[0].startswith("SELECT d.id, d.vendor")
    assert named[1] == _SEMIJOIN_HEAD + _IP_EXPR + _SEMIJOIN_TAIL
    assert len(log.named) == 2 and log.closed_named == log.named


def test_narrow_projection_execute_failure_falls_back_in_same_snapshot_before_first_yield(monkeypatch: Any) -> None:
    dataset = _JoinedDataset({1: 2, 2: 0, 3: 3})
    repo, log = _joined_repo(dataset, [1, 2, 3], monkeypatch, fail_execute=True)

    batches = list(_narrow(repo))

    _assert_legacy_fallback(dataset, log, batches)
    assert [e[1] for e in log.executions].count(_SET_SNAPSHOT) == 1  # same transaction, no second snapshot


def test_narrow_projection_first_fetch_failure_falls_back_in_same_snapshot_before_first_yield(
    monkeypatch: Any,
) -> None:
    dataset = _JoinedDataset({1: 2, 2: 0, 3: 3})
    repo, log = _joined_repo(dataset, [1, 2, 3], monkeypatch, fail_fetch_at=1)

    batches = list(_narrow(repo))

    _assert_legacy_fallback(dataset, log, batches)
    assert log.joined_fetches == 1


def test_narrow_projection_midstream_failure_propagates_without_replay_or_empty_candidates(monkeypatch: Any) -> None:
    dataset, candidates = _boundary_dataset()
    first_yield_fetch = -(-(dataset.row_count(candidates[:250]) + 1) // _TEST_FETCH_ROWS)
    repo, log = _joined_repo(dataset, candidates, monkeypatch, fail_fetch_at=first_yield_fetch + 1)
    iterator = _narrow(repo)

    yielded = [next(iterator)]
    try:
        next(iterator)
    except RuntimeError as exc:
        assert str(exc) == "joined fetch failed"
    else:  # pragma: no cover - a lost tail must never look like a complete (shorter) result
        raise AssertionError("mid-stream failure was swallowed")

    # The already-yielded batch is intact and is never replayed through a fallback path.
    assert _project(yielded) == dataset.expected_batches(candidates)[:1]
    assert not [e for e in log.executions if e[0] is not None and e[1].startswith("SELECT d.* FROM")]
    assert _STREAM_ROLLBACK not in [e[1] for e in log.executions]
    assert log.closed_named == log.named and len(log.named) == 1


def test_live_mac_page_pushes_selected_mac_predicate_before_count_and_keeps_original_id() -> None:
    influx, client = _influx(pd.DataFrame({"total": [1], "series_id": ["A0:00:00:00:00:01"]}))
    population = SourceSelectorPopulation(influx, MagicMock(), MagicMock(), MagicMock())
    request = SelectorPageRequest(
        source="mac_traffic",
        start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        stop=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    call = _Call(
        request=request,
        module="mac_traffic",
        measurement="mac_traffic",
        id_tag="mac_address",
        start=request.start.isoformat(),
        stop=request.stop.isoformat(),
        mac_selected={MAC},
    )

    page = population._live_page(call, limit=50, offset=0)

    assert page.total == 1
    assert list(page.items) == ["A0:00:00:00:00:01"]
    sql = client.queries[0]
    counted_at = sql.index("counted AS")
    assert MAC in sql[:counted_at].lower()


UDP_PROTOCOL = "Ethernet:IPv4:UDP"


class _GatedProtocolRepo:
    """Fake Influx repository whose scoped protocol lookup blocks on an Event gate.

    The first lookup sets ``first_entered`` and the second sets ``second_entered``
    (a second lookup means the concurrent calls were NOT coalesced). Every lookup
    then waits for ``release``; when ``fail`` is set it raises after the gate.
    """

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.needles: list[str] = []
        self.first_entered = threading.Event()
        self.second_entered = threading.Event()
        self.release = threading.Event()
        self._lock = threading.Lock()

    def query_matching_protocols(self, needle: str) -> list[str]:
        with self._lock:
            self.needles.append(needle)
            count = len(self.needles)
        if count == 1:
            self.first_entered.set()
        elif count == 2:
            self.second_entered.set()
        assert self.release.wait(timeout=5.0), "test gate was never released"
        if self.fail:
            raise RuntimeError("scoped lookup failed")
        return [PROTOCOL, UDP_PROTOCOL]

    def query_distinct_tags(self, measurement: str, tag: str) -> list[str]:
        return [PROTOCOL, UDP_PROTOCOL]


def _concurrent_matching_hashes(repo: _GatedProtocolRepo, resolver: ProtoHashResolver, needle: str) -> list[list[str]]:
    """Issue the same lookup from two worker threads while the first query is held open.

    The second caller starts only after the first query is in flight. A short
    grace period then lets it reach the resolver; if it issues its own query it
    trips ``second_entered`` before the gate is released.
    """
    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            first = pool.submit(resolver.matching_hashes, needle)
            assert repo.first_entered.wait(timeout=5.0), "first lookup never started"
            second = pool.submit(resolver.matching_hashes, needle)
            joined_as_duplicate_query = repo.second_entered.wait(timeout=0.3)
        finally:
            repo.release.set()
        results = [first.result(timeout=5.0), second.result(timeout=5.0)]
    assert not joined_as_duplicate_query, "second concurrent caller issued its own scoped query"
    return results


def test_concurrent_identical_needle_lookups_share_one_query_without_retaining_cache() -> None:
    repo = _GatedProtocolRepo()
    resolver = ProtoHashResolver(repo)  # type: ignore[arg-type]

    first, second = _concurrent_matching_hashes(repo, resolver, "TCP")

    # Exactly one simultaneous query served both callers, each with the full result.
    assert repo.needles == ["TCP"]
    assert first == second == [proto_series_hash(PROTOCOL)]
    assert first is not second  # callers never share a mutable list
    # The partial scoped result is never retained or used to advance the refresh clock.
    assert resolver._cache == {}
    assert resolver._last_refresh == 0.0

    # Coalescing covers only simultaneous calls: a later call must query again.
    assert resolver.matching_hashes("TCP") == [proto_series_hash(PROTOCOL)]
    assert repo.needles == ["TCP", "TCP"]
    assert resolver._cache == {}
    assert resolver._last_refresh == 0.0


def test_concurrent_lookup_failure_reaches_all_callers_as_fallback_and_clears_inflight_state() -> None:
    repo = _GatedProtocolRepo(fail=True)
    resolver = ProtoHashResolver(repo)  # type: ignore[arg-type]

    first, second = _concurrent_matching_hashes(repo, resolver, "TCP")

    # One failed query; both callers fall back to the (empty) cache exactly like a single caller.
    assert repo.needles == ["TCP"]
    assert first == second == []
    assert resolver._cache == {} and resolver._last_refresh == 0.0

    # The failed in-flight entry must not linger: the next call queries again and can succeed.
    repo.fail = False
    assert resolver.matching_hashes("TCP") == [proto_series_hash(PROTOCOL)]
    assert repo.needles == ["TCP", "TCP"]


def test_complete_cache_still_answers_matching_hashes_without_scoped_query() -> None:
    repo = _GatedProtocolRepo()
    repo.release.set()
    resolver = ProtoHashResolver(repo)  # type: ignore[arg-type]
    resolver.refresh()
    assert resolver._last_refresh > 0.0

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(resolver.matching_hashes, ["tcp", "TCP"]))

    assert results == [[proto_series_hash(PROTOCOL)]] * 2
    assert repo.needles == []


def test_topology_duplicate_alarm_patterns_do_not_repeat_identical_match_work(monkeypatch: Any) -> None:
    from otalon_api.services.topology_service import TopologyService

    calls: list[tuple[str, str]] = []

    def matching(pattern: str, uci: str) -> bool:
        calls.append((pattern, uci))
        return False

    monkeypatch.setattr("otalon_api.services.topology_service.match_uci_pattern", matching)
    edges = {("1", "2"): {"ucis": ["one", "two"]}}
    TopologyService._mark_anomalies({}, {}, edges, {}, ["pattern-a", "pattern-a", "pattern-b"])
    # Candidate indexing changes traversal order, not the unique pair set.
    assert len(calls) == 4
    assert set(calls) == {("pattern-a", "one"), ("pattern-a", "two"), ("pattern-b", "one"), ("pattern-b", "two")}
    assert edges[("1", "2")]["is_anomaly"] is False
