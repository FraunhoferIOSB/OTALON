"""Focused regressions for the connection selector compact profile stream."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any
from unittest.mock import Mock

import pytest

from otalon_api.domain.topology.uci import base_key_without_ports
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.selector_service import ConnectionSelectorPopulation


class _Cursor:
    def __init__(self, connection: "_Connection", *, fail_query: bool = False) -> None:
        self.connection = connection
        self.fail_query = fail_query
        self.rows: list[dict[str, Any]] = []
        self.closed = False

    def __enter__(self) -> "_Cursor":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def execute(self, statement: str, params: tuple[Any, ...] | None = None) -> None:
        normalized = statement.lstrip()
        self.connection.statements.append((normalized, params))
        if normalized.startswith("SET TRANSACTION"):
            return
        if self.fail_query:
            raise RuntimeError("stream query failed")
        # Keyset tuple: (after, after, per-table LIMIT, after, after, per-table LIMIT, page LIMIT).
        assert params is not None and len(params) == 7
        after, after_again, bounds_limit, freq_after, freq_after_again, freq_limit, limit = params
        assert after == after_again == freq_after == freq_after_again
        assert bounds_limit == freq_limit == limit == 250
        # Canonical scope only: legacy ``netcap`` aliases never participate.
        bound_ids = {row["series_id"] for row in self.connection.bounds if row["module"] == "conn"}
        frequency_ids = {row["series_id"] for row in self.connection.frequency if row["module"] == "conn"}
        page = sorted(key for key in bound_ids | frequency_ids if after is None or key > after)[:limit]
        self.rows = [
            {
                "series_id": key,
                "has_bounds": key in bound_ids,
                "has_frequency_profile": key in frequency_ids,
            }
            for key in page
        ]
        self.connection.result_batch_sizes.append(len(self.rows))

    def fetchmany(self, size: int) -> list[dict[str, Any]]:
        assert len(self.rows) <= size
        rows, self.rows = self.rows, []
        return rows

    def close(self) -> None:
        self.closed = True


class _Connection:
    def __init__(
        self,
        *,
        bounds: list[dict[str, str]],
        frequency: list[dict[str, str]],
        fail_query: bool = False,
    ) -> None:
        self.bounds = bounds
        self.frequency = frequency
        self.fail_query = fail_query
        self.statements: list[tuple[str, tuple[Any, ...] | None]] = []
        self.result_batch_sizes: list[int] = []
        self.cursors: list[_Cursor] = []
        self.topology_context_closed = False

    def cursor(self, **_kwargs: Any) -> _Cursor:
        cursor = _Cursor(self, fail_query=self.fail_query)
        self.cursors.append(cursor)
        return cursor


def _repository(
    *,
    bounds: list[dict[str, str]] | None = None,
    frequency: list[dict[str, str]] | None = None,
    fail_query: bool = False,
) -> tuple[PostgresRepository, _Connection]:
    connection = _Connection(bounds=bounds or [], frequency=frequency or [], fail_query=fail_query)
    repository = PostgresRepository.__new__(PostgresRepository)

    @contextmanager
    def topology_connection():
        try:
            yield connection
        finally:
            connection.topology_context_closed = True

    repository._topology_connection = topology_connection
    return repository, connection


def _sid(src_mac: str, dst_mac: str, src_port: str, dst_port: str, protocol: str = "tcp") -> str:
    return f"{src_mac}/{dst_mac}/1/6/10.0.0.1/10.0.0.2/{src_port}/{dst_port}/{protocol}"


def _population(repository: PostgresRepository) -> ConnectionSelectorPopulation:
    population = ConnectionSelectorPopulation.__new__(ConnectionSelectorPopulation)
    population._postgres = repository
    population._stats = {"flag_queries": 0}
    return population


def _legacy_global_bases(
    repository: PostgresRepository,
    ids: list[str],
) -> tuple[set[tuple[str, ...]], set[tuple[str, ...]]]:
    profiled: set[tuple[str, ...]] = set()
    frequency: set[tuple[str, ...]] = set()
    for offset in range(0, len(ids), 250):
        flags = repository.query_selector_profile_flags("conn", ids[offset : offset + 250])
        for series_id, flag in flags.items():
            base = base_key_without_ports(series_id)
            if flag["profiled"]:
                profiled.add(base)
            if flag["has_frequency_profile"]:
                frequency.add(base)
    return profiled, frequency


def test_compact_stream_uses_bounded_keyset_pages_not_raw_id_sql_fanout() -> None:
    profiles = [{"module": "conn", "series_id": _sid(f"m{index:03}", "peer", "1", "2")} for index in range(251)]
    repository, connection = _repository(frequency=profiles)
    raw_ids = [_sid(f"m{index:03}", "peer", "1", "2") for index in range(1200)]
    repository.query_selector_profile_flags = Mock(side_effect=AssertionError("legacy raw-ID lookup called"))

    profiled, frequency = _population(repository)._profile_bases(raw_ids)

    assert profiled == {base_key_without_ports(profile["series_id"]) for profile in profiles}
    assert frequency == profiled
    selects = [(statement, params) for statement, params in connection.statements if statement.startswith("WITH")]
    assert len(selects) == 3
    assert all("ORDER BY series_id" in statement and "LIMIT" in statement for statement, _ in selects)
    assert all(params is not None and params[-1] == 250 for _, params in selects)
    assert connection.result_batch_sizes == [250, 1, 0]
    assert all(size <= 250 for size in connection.result_batch_sizes)
    assert sum(population_size for population_size in connection.result_batch_sizes) == 251


def test_compact_results_match_retained_flags_with_global_outer_batch_union() -> None:
    shared_first = _sid("shared", "peer", "100", "80", "tcp/http")
    shared_last = _sid("shared", "peer", "200", "443", "tcp/http")
    ids = [
        shared_first,
        *(_sid(f"host{index}", "peer", "1", "2") for index in range(1, 250)),
        shared_last,
        _sid("tail", "peer", "3", "4"),
    ]
    admitted_later_chunk = _sid("shared", "peer", "200", "*", "tcp/http")
    bounds = [{"module": "conn", "series_id": _sid("host1", "peer", "1", "2")}]
    frequency = [{"module": "conn", "series_id": admitted_later_chunk}]
    repository, _connection = _repository(bounds=bounds, frequency=frequency)

    def execute_legacy(_sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        candidates = set(params["candidate_ids"])
        rows: list[dict[str, Any]] = []
        for row in bounds:
            if row["series_id"] in candidates:
                rows.append({"series_id": row["series_id"], "has_bounds": True, "has_frequency_profile": False})
        for row in frequency:
            if row["series_id"] in candidates:
                rows.append({"series_id": row["series_id"], "has_bounds": False, "has_frequency_profile": True})
        return rows

    repository._execute_query = execute_legacy
    old_result = _legacy_global_bases(repository, ids)
    new_result = _population(repository)._profile_bases(ids)

    assert new_result == old_result
    assert base_key_without_ports(shared_first) in new_result[1]
    assert base_key_without_ports(ids[1]) in new_result[0]


def test_candidate_admission_preserves_ports_protocol_tail_and_independent_flags() -> None:
    exact_bounds = _sid("exact", "peer", "100", "80", "tcp/http")
    source_wildcard = _sid("source-wild", "peer", "200", "*", "udp/dns")
    destination_wildcard = _sid("destination-wild", "peer", "*", "443", "tcp/https")
    both_wildcard = _sid("both-wild", "peer", "*", "*", "icmp")
    wrong_port = _sid("negative", "peer", "55", "999", "tcp/http")
    raw_ids = [
        _sid("exact", "peer", "100", "80", "tcp/http"),
        _sid("source-wild", "peer", "200", "53", "udp/dns"),
        _sid("destination-wild", "peer", "300", "443", "tcp/https"),
        _sid("both-wild", "peer", "400", "500", "icmp"),
        _sid("negative", "peer", "55", "80", "tcp/http"),
    ]
    bounds = [
        {"module": "conn", "series_id": exact_bounds},
        {"module": "conn", "series_id": both_wildcard},
    ]
    frequency = [
        {"module": "conn", "series_id": source_wildcard},
        {"module": "conn", "series_id": destination_wildcard},
        {"module": "conn", "series_id": wrong_port},
        {"module": "conn", "series_id": _sid("unrelated", "peer", "*", "*", "tcp/http")},
    ]
    repository, _connection = _repository(bounds=bounds, frequency=frequency)

    profiled, has_frequency = _population(repository)._profile_bases(raw_ids)

    # profiled = bounds OR frequency; frequency is a subset of profiled.
    assert profiled == {
        base_key_without_ports(raw_ids[0]),
        base_key_without_ports(raw_ids[1]),
        base_key_without_ports(raw_ids[2]),
        base_key_without_ports(raw_ids[3]),
    }
    assert has_frequency == {
        base_key_without_ports(raw_ids[1]),
        base_key_without_ports(raw_ids[2]),
    }
    assert has_frequency <= profiled
    assert base_key_without_ports(raw_ids[0]) not in has_frequency
    assert base_key_without_ports(raw_ids[3]) not in has_frequency
    assert base_key_without_ports(raw_ids[4]) not in profiled | has_frequency


def test_connection_stream_uses_repeatable_read_compact_rows_and_canonical_scope_only() -> None:
    canonical_bound = {"module": "conn", "series_id": _sid("canonical", "peer", "1", "2")}
    alias_bound = {"module": "netcap", "series_id": _sid("legacy", "peer", "1", "2")}
    canonical_frequency = {"module": "conn", "series_id": _sid("rhythm", "peer", "1", "2")}
    alias_frequency = {"module": "netcap", "series_id": _sid("wrong-module", "peer", "1", "2")}
    repository, connection = _repository(
        bounds=[canonical_bound, alias_bound], frequency=[canonical_frequency, alias_frequency]
    )

    rows = [row for batch in repository.iter_selector_profile_identity_batches("conn") for row in batch]

    assert rows == [
        {"series_id": canonical_bound["series_id"], "has_bounds": True, "has_frequency_profile": False},
        {"series_id": canonical_frequency["series_id"], "has_bounds": False, "has_frequency_profile": True},
    ]
    assert connection.statements[0][0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    select_sql = [statement for statement, _ in connection.statements if statement.startswith("WITH")]
    assert len(select_sql) == 2
    assert all("bounds" in statement and "frequency_profiles" in statement for statement in select_sql)
    assert all("series_id >" in statement and "LIMIT" in statement for statement in select_sql)
    assert all("DISTINCT" in statement and "UNION" in statement for statement in select_sql)
    # Canonical scope only: the SQL never names the legacy alias module.
    assert all("netcap" not in statement for statement in select_sql)
    assert all(statement.count("module = 'conn'") >= 4 for statement in select_sql)

    first_params, cursor_params = [
        params for statement, params in connection.statements if statement.startswith("WITH")
    ]
    last_id = canonical_frequency["series_id"]
    assert first_params == (None, None, 250, None, None, 250, 250)
    assert cursor_params == (last_id, last_id, 250, last_id, last_id, 250, 250)


def test_legacy_netcap_aliases_are_excluded_and_match_retained_reference() -> None:
    alias_bound = {"module": "netcap", "series_id": _sid("legacy", "peer", "1", "2")}
    alias_frequency = {"module": "netcap", "series_id": _sid("legacy-rhythm", "peer", "*", "*")}
    same_identity = _sid("same", "peer", "1", "2")
    canonical_bound = {"module": "conn", "series_id": same_identity}
    alias_duplicate = {"module": "netcap", "series_id": same_identity}
    ids = [
        _sid("legacy", "peer", "1", "2"),
        _sid("legacy-rhythm", "peer", "7", "8"),
        same_identity,
    ]
    bounds = [alias_bound, canonical_bound, alias_duplicate]
    frequency = [alias_frequency]
    repository, _connection = _repository(bounds=bounds, frequency=frequency)

    def execute_legacy(sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        # Mirrors the retained SQL: module = 'conn' on BOTH tables, no alias.
        assert "module = 'conn'" in sql and "netcap" not in sql
        candidates = set(params["candidate_ids"])
        rows: list[dict[str, Any]] = []
        for row in frequency:
            if row["module"] == "conn" and row["series_id"] in candidates:
                rows.append({"series_id": row["series_id"], "has_bounds": False, "has_frequency_profile": True})
        for row in bounds:
            if row["module"] == "conn" and row["series_id"] in candidates:
                rows.append({"series_id": row["series_id"], "has_bounds": True, "has_frequency_profile": False})
        return rows

    repository._execute_query = execute_legacy
    old_result = _legacy_global_bases(repository, ids)
    new_result = _population(repository)._profile_bases(ids)

    assert new_result == old_result
    assert new_result == ({base_key_without_ports(same_identity)}, set())
    assert base_key_without_ports(ids[0]) not in new_result[0]
    assert base_key_without_ports(ids[1]) not in new_result[0] | new_result[1]

    alias_only_repository, _alias_connection = _repository(bounds=[alias_bound], frequency=[alias_frequency])
    alias_rows = [
        row for batch in alias_only_repository.iter_selector_profile_identity_batches("conn") for row in batch
    ]
    assert alias_rows == []
    assert _population(alias_only_repository)._profile_bases(ids) == (set(), set())


def test_profile_index_is_inverted_without_four_candidates_per_raw_id(monkeypatch: pytest.MonkeyPatch) -> None:
    from otalon_api.services import selector_service

    raw_ids = [_sid(f"host{index:06}", "peer", str(1000 + index % 50), "443") for index in range(20000)]
    exact_profile = _sid("host000005", "peer", "1005", "443")
    wildcard_profile = _sid("host000007", "peer", "*", "*")
    repository, connection = _repository(
        bounds=[{"module": "conn", "series_id": exact_profile}],
        frequency=[{"module": "conn", "series_id": wildcard_profile}],
    )
    population = _population(repository)
    original_parse = selector_service.parse_uci
    parse_calls = 0
    stream_closed_before_first_parse: list[bool] = []

    def counting_parse(series_id: str) -> Any:
        nonlocal parse_calls
        if parse_calls == 0:
            stream_closed_before_first_parse.append(
                bool(connection.cursors) and all(cursor.closed for cursor in connection.cursors)
            )
        parse_calls += 1
        return original_parse(series_id)

    monkeypatch.setattr(selector_service, "parse_uci", counting_parse)
    profiled, frequency = population._profile_bases(raw_ids)

    # The compact profile stream is fully consumed and released BEFORE any raw ID is
    # parsed (no up-front 4*N candidate map), then ONE pass parses each raw ID once.
    assert stream_closed_before_first_parse == [True]
    assert parse_calls == len(raw_ids)
    # Output: exact bounds admit only their own base; the wildcard frequency profile admits
    # its base (profiled via frequency, frequency subset of profiled).
    assert profiled == {base_key_without_ports(exact_profile), base_key_without_ports(wildcard_profile)}
    assert frequency == {base_key_without_ports(wildcard_profile)}
    assert frequency <= profiled


def test_profile_stream_does_not_turn_unmatched_frequency_profiles_into_silent_rows() -> None:
    live_id = _sid("live", "peer", "10", "20")
    unrelated_silent_id = _sid("silent", "peer", "10", "20")
    repository, _connection = _repository(frequency=[{"module": "conn", "series_id": unrelated_silent_id}])
    repository.iter_selector_frequency_profiles = Mock(side_effect=AssertionError("silent stream reused"))

    profiled, frequency = _population(repository)._profile_bases([live_id])

    assert profiled == set()
    assert frequency == set()
    repository.iter_selector_frequency_profiles.assert_not_called()


def test_profile_stream_early_close_releases_cursor_and_connection_context() -> None:
    profiles = [{"module": "conn", "series_id": _sid(f"host{index:03}", "peer", "1", "2")} for index in range(251)]
    repository, connection = _repository(frequency=profiles)
    iterator = repository.iter_selector_profile_identity_batches("conn")

    first_batch = next(iterator)
    iterator.close()

    assert len(first_batch) == 250
    assert connection.cursors[0].closed
    assert connection.topology_context_closed


def test_profile_stream_propagates_query_errors_and_cleans_up() -> None:
    repository, connection = _repository(frequency=[{"module": "conn", "series_id": "a/b"}], fail_query=True)

    with pytest.raises(RuntimeError, match="stream query failed"):
        next(repository.iter_selector_profile_identity_batches("conn"))

    assert connection.cursors[0].closed
    assert connection.topology_context_closed


def test_profile_stream_is_specific_to_canonical_connection_module() -> None:
    repository, _connection = _repository()

    with pytest.raises(ValueError, match="conn"):
        next(repository.iter_selector_profile_identity_batches("mac_traffic"))
