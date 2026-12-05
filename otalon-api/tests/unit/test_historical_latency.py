"""Deterministic SQL-shape tests for bounded historical selector latency."""

from __future__ import annotations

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


def _topology_repo(log: _TopologyLog) -> PostgresRepository:
    from contextlib import contextmanager

    repo = PostgresRepository.__new__(PostgresRepository)

    @contextmanager
    def connection() -> Any:
        yield _FakeConnection(log)

    repo.connection = connection  # type: ignore[method-assign]
    return repo


def test_topology_candidates_run_one_scoped_union_statement_through_one_named_cursor() -> None:
    log = _TopologyLog(total=600)
    repo = _topology_repo(log)
    ips = [f"10.0.{index // 250}.{index % 250 + 1}" for index in range(300)]
    macs = [f"02:00:00:00:{index // 250:02x}:{index % 250:02x}" for index in range(260)]

    batches = list(repo.iter_topology_candidate_devices(ips, macs))

    assert [len(rows) for rows, _interfaces in batches] == [250, 250, 100]
    candidate = [entry for entry in log.executions if "JOIN devices" in entry[1]]
    # 560 keys > 250, yet exactly one candidate statement: no per-chunk repetition.
    assert len(candidate) == 1
    name, statement, params = candidate[0]
    assert name is not None and log.named == [name]
    assert statement.count("unnest(") == 2 and "UNION" in statement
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
