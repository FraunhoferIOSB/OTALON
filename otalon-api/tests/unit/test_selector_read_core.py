"""SQL SHAPE/MOCK tests only; these do not execute PostgreSQL dialect behavior."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from unittest.mock import Mock

import pytest

from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.timeseries_service import TimeseriesService

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = START + timedelta(hours=1)


class FakeCursor:
    """Cursor double recording statements; optionally yields one device batch."""

    def __init__(self, calls: list[tuple[str, Any]], devices: list[dict[str, Any]] | None = None) -> None:
        self.calls = calls
        self.devices = devices
        self.current = ""
        self.device_batch_served = False

    def __enter__(self) -> FakeCursor:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None

    def execute(self, statement: str, params: Any = None) -> None:
        self.calls.append((statement, params))
        self.current = statement

    def fetchmany(self, size: int) -> list[Any]:
        assert size == 250
        if self.devices and "SELECT d.*" in self.current and not self.device_batch_served:
            self.device_batch_served = True
            return list(self.devices)
        return []


class FakeConnection:
    def __init__(self, calls: list[tuple[str, Any]], devices: list[dict[str, Any]] | None = None) -> None:
        self.calls = calls
        self.devices = devices

    def cursor(self, **_kwargs: Any) -> FakeCursor:
        return FakeCursor(self.calls, self.devices)


class StubRepository(PostgresRepository):
    """Typed repository seam: records SQL and returns controlled rows (no database)."""

    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        # The real constructor is intentionally not run; no pool or DSN is ever created.
        self.rows = rows or []
        self.executions: list[tuple[str, Any]] = []
        self.error: Exception | None = None
        self.fake_connection: Any = None

    def _execute_query(self, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.executions.append((sql, params))
        if self.error is not None:
            raise self.error
        return self._rows_for(params)

    def _execute_query_with_timeout(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
        timeout_seconds: int = 10,
    ) -> list[dict[str, Any]]:
        self.executions.append((sql, params))
        if self.error is not None:
            raise self.error
        return self._rows_for(params)

    def _rows_for(self, _params: dict[str, Any] | None) -> list[dict[str, Any]]:
        return self.rows

    @contextmanager
    def _topology_connection(self) -> Iterator[Any]:
        yield self.fake_connection


class ProfileTableRepository(StubRepository):
    """Controlled canonical conn profile rows (series_id, has_frequency_profile, has_bounds).

    This is a mock of the two profile tables restricted to the supplied candidate array;
    it is NOT PostgreSQL proof. ``leaked`` rows are returned by the candidate query even
    when they were not requested, to prove a key outside the generated candidates cannot
    fabricate membership.
    """

    def __init__(self, table: list[tuple[str, bool, bool]], leaked: list[tuple[str, bool, bool]] | None = None) -> None:
        super().__init__()
        self.table = table
        self.leaked = leaked or []

    def _rows_for(self, params: dict[str, Any] | None) -> list[dict[str, Any]]:
        assert params is not None
        if "candidate_ids" in params:
            wanted = set(params["candidate_ids"])
            matching = [row for row in self.table if row[0] in wanted]
            return [
                {"series_id": series_id, "has_frequency_profile": frequency, "has_bounds": bounds}
                for series_id, frequency, bounds in matching + self.leaked
            ]
        wanted = set(params["series_ids"])
        return [{"series_id": series_id} for series_id, _frequency, _bounds in self.table if series_id in wanted]


def _repository(rows: list[dict[str, Any]] | None = None) -> tuple[StubRepository, list[tuple[str, Any]]]:
    repository = StubRepository(rows)
    return repository, repository.executions


@pytest.mark.parametrize("module", ["conn", "mac_traffic", "proto_traffic"])
def test_candidate_module_id_allowlist_and_candidate_cap(module: str) -> None:
    repository, executions = _repository([])
    assert repository.query_selector_profile_flags(module, []) == {}
    assert executions == []
    with pytest.raises(ValueError):
        repository.query_selector_profile_flags("netcap", ["safe"])
    with pytest.raises(ValueError):
        repository.query_selector_direct_evidence(module, ["x"] * 251, START, STOP)
    with pytest.raises(ValueError):
        repository.query_selector_profile_flags(module, ["x" * 513])
    assert executions == []


def test_profile_flags_are_canonical_bounded_and_keep_conn_base_membership() -> None:
    repository, executions = _repository(
        [
            {"series_id": "a/b/0/6/c/d/80/*/p", "has_frequency_profile": True, "has_bounds": False},
            {"series_id": "other", "has_frequency_profile": False, "has_bounds": True},
        ]
    )
    ids = [f"a/b/0/6/c/d/{index}/443/p" for index in range(125)]
    result = repository.query_selector_profile_flags("conn", ids)
    assert len(result) == 125
    assert result[ids[80]] == {"profiled": True, "has_frequency_profile": True}
    statements = [statement for statement, _params in executions]
    assert all("frequency_profiles" in statement and "bounds" in statement for statement in statements)
    assert all("module = 'conn'" in statement for statement in statements)
    assert all("netcap" not in statement for statement in statements)
    assert all(len(params["candidate_ids"]) <= 250 for _statement, params in executions)

    repository, executions = _repository([])
    repository.query_selector_profile_flags("mac_traffic", ["mac-key"])
    statement, params = executions[0]
    assert "profile.module = %(module)s" in statement
    assert "has_frequency_profile OR has_bounds" in statement
    assert params == {"module": "mac_traffic", "series_ids": ["mac-key"]}


def test_conn_profile_membership_is_correlated_across_candidate_chunks_like_service_oracle() -> None:
    """Mocked canonical rows; same whole-list result as the unchanged TimeseriesService."""
    base = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2"
    proto = "Ethernet:IPv4:TCP"
    same_base = [f"{base}/{port}/443/{proto}" for port in range(125)]
    bounds_base = "02:00:00:00:00:03/02:00:00:00:00:04/0/6/192.0.2.3/192.0.2.4"
    bounds_only = [f"{bounds_base}/{port}/53/{proto}" for port in (1, 2)]
    unknown_base = "02:00:00:00:00:05/02:00:00:00:00:06/0/6/192.0.2.5/192.0.2.6"
    unknown = [f"{unknown_base}/1/2/{proto}", f"{unknown_base}/3/4/{proto}"]
    requested = same_base + bounds_only + unknown
    table = [
        (f"{base}/100/*/{proto}", True, False),  # frequency-only, port 100 only
        (f"{bounds_base}/*/*/{proto}", False, True),  # bounds-only wildcard
    ]
    leaked = [(f"{unknown_base}/9/9/{proto}", True, True)]  # not a generated candidate

    repository = ProfileTableRepository(table, leaked)
    flags = repository.query_selector_profile_flags("conn", requested)
    assert len(repository.executions) >= 2  # generated candidates exceed one 250-value array
    assert all(len(params["candidate_ids"]) <= 250 for _statement, params in repository.executions)

    oracle_repository = ProfileTableRepository(table)
    oracle = TimeseriesService(Mock(), Mock(), oracle_repository).profiled_series_ids(requested)
    assert {series_id for series_id in requested if flags[series_id]["profiled"]} == oracle
    assert all(flags[series_id] == {"profiled": True, "has_frequency_profile": True} for series_id in same_base)
    assert all(flags[series_id] == {"profiled": True, "has_frequency_profile": False} for series_id in bounds_only)
    assert all(flags[series_id] == {"profiled": False, "has_frequency_profile": False} for series_id in unknown)
    assert list(flags) == requested


def test_conn_profile_slash_protocol_uses_parse_uci_like_service_oracle() -> None:
    """The profile contract is parse_uci (split('/', 8)); this does not change JS sibling parsing."""
    base = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2"
    slash = "Ethernet:IPv4:TCP/HTTP"
    requested = [f"{base}/80/443/{slash}", f"{base}/81/443/{slash}", f"{base}/80/443/Ethernet:IPv4:TCP"]
    table = [(f"{base}/80/*/{slash}", False, True)]
    flags = ProfileTableRepository(table).query_selector_profile_flags("conn", requested)
    oracle = TimeseriesService(Mock(), Mock(), ProfileTableRepository(table)).profiled_series_ids(requested)
    assert oracle == set(requested[:2])
    assert {series_id for series_id in requested if flags[series_id]["profiled"]} == oracle
    assert flags[requested[0]] == {"profiled": True, "has_frequency_profile": False}
    assert flags[requested[2]] == {"profiled": False, "has_frequency_profile": False}


def test_alarm_scope_default_first50_and_explicit_scope_are_distinct() -> None:
    repository, executions = _repository([])
    assert repository.query_selector_alarm_scope(START, STOP) == []
    default_sql, default_params = executions[-1]
    assert "start_timestamp <= %(stop)s AND end_timestamp >= %(start)s" in default_sql
    assert "ORDER BY start_timestamp DESC\n                LIMIT 50" in default_sql
    assert "module =" not in default_sql
    assert "id ASC" not in default_sql
    assert "is_active" not in default_sql.split("WHERE", 1)[-1]
    assert default_params == {"start": START, "stop": STOP}

    assert repository.query_selector_alarm_scope(START, STOP, ["id-1", "id-2"]) == []
    explicit_sql, explicit_params = executions[-1]
    assert "replace(id, '-', '') = ANY(%(group_ids)s::text[])" in explicit_sql
    assert "start_timestamp <= %(stop)s AND end_timestamp >= %(start)s" in explicit_sql
    assert "LIMIT" not in explicit_sql
    assert "ORDER BY start_timestamp DESC, id ASC" in explicit_sql
    assert "uuid" not in explicit_sql.lower()
    assert explicit_params == {"start": START, "stop": STOP, "group_ids": ["id1", "id2"]}
    before = len(executions)
    assert repository.query_selector_alarm_scope(START, STOP, []) == []
    assert len(executions) == before


def test_metadata_candidate_contract_is_trimmed_bounded_and_failure_propagates() -> None:
    repository, _executions = _repository([])
    with pytest.raises(ValueError):
        list(repository.iter_selector_metadata_batches(ips=[f"ip-{index}" for index in range(251)]))
    calls: list[tuple[str, Any]] = []
    repository.fake_connection = FakeConnection(calls)
    list(repository.iter_selector_metadata_batches(ips=["candidate-ip"]))
    device_reads = [(statement, params) for statement, params in calls if "SELECT d.*" in statement]
    assert len(device_reads) == 1
    assert "candidate_ip" in device_reads[0][0]
    assert device_reads[0][1] == (["candidate-ip"], 250)

    repository.error = RuntimeError("SQL failure")
    with pytest.raises(RuntimeError, match="SQL failure"):
        repository.query_selector_direct_evidence("conn", ["x"], START, STOP)


def test_metadata_sql_shape_filters_eligibility_before_limit_and_fetches_all_interfaces() -> None:
    repository, _executions = _repository([])
    calls: list[tuple[str, Any]] = []
    repository.fake_connection = FakeConnection(calls, [{"id": 1}])
    results = list(repository.iter_selector_metadata_batches(ips=[" 10.0.0.1 ", "10.0.0.1"], macs=[" AA:BB "]))
    assert len(results) == 1
    device_sql, params = next((statement, params) for statement, params in calls if "SELECT d.*" in statement)
    assert "eligible.ipv4_address <<= '192.168.0.0/24'::cidr" in device_sql
    assert "masklen(eligible.ipv4_address) = 32" in device_sql
    assert "ORDER BY d.id ASC LIMIT %s" in device_sql
    assert "candidate_ip" in device_sql and "candidate_mac" in device_sql
    assert params == (["10.0.0.1"], ["aa:bb"], 250)
    interface_sql = next(
        statement for statement, _params in calls if "FROM network_interfaces WHERE device_id" in statement
    )
    assert "ORDER BY device_id ASC, id ASC" in interface_sql


def test_direct_evidence_sql_is_exact_windowed_json_array_projection() -> None:
    repository, executions = _repository(
        [{"series_id": "quoted/'key", "features": ["octets"], "state": "BoundViolation", "rhythm_anomaly": True}]
    )
    result = repository.query_selector_direct_evidence("proto_traffic", ["quoted/'key"], START, STOP)
    assert result == {"quoted/'key": {"features": ["octets"], "state": "BoundViolation", "rhythm_anomaly": True}}
    statement, params = executions[0]
    assert "anomaly.start_ts <= %(stop)s AND anomaly.end_ts >= %(start)s" in statement
    assert "anomaly.module = %(module)s" in statement
    assert "to_jsonb(anomaly.violated_features)" in statement
    assert "jsonb_typeof(matching.feature_json) = 'array'" in statement
    assert "anomaly_type = 'NoBounds'" in statement
    assert "FrequencyAnomaly" in statement and "AbsenceAnomaly" in statement
    assert params == {"module": "proto_traffic", "series_ids": ["quoted/'key"], "start": START, "stop": STOP}


def test_default_metadata_scan_is_explicit_and_not_candidate_filtered() -> None:
    repository, _executions = _repository([])
    calls: list[tuple[str, Any]] = []
    repository.fake_connection = FakeConnection(calls)
    assert list(repository.iter_selector_metadata_batches()) == []
    statement, params = next((statement, params) for statement, params in calls if "SELECT d.*" in statement)
    assert "eligible.ipv4_address" in statement
    assert "candidate_ip" not in statement and "candidate_mac" not in statement
    assert params == (250,)


def test_alarm_query_and_direct_evidence_database_errors_are_not_hidden() -> None:
    repository, _executions = _repository([])
    repository.error = RuntimeError("alarm read failed")
    with pytest.raises(RuntimeError, match="alarm read failed"):
        repository.query_selector_alarm_scope(START, STOP)
