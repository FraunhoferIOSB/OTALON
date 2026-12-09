"""Deterministic SQL-shape tests for bounded historical selector latency."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pandas as pd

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
