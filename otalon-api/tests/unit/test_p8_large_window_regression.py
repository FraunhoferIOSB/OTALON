"""Tests-only measurement of unchanged ConnectionSelectorPopulation and PG fan-out.

Synthetic fixtures and method spies only. No live database, HTTP, configuration,
source edits or fabricated live timing. Printed durations are fixture timings.
"""

from __future__ import annotations

import json
import time

import pytest

from otalon_api.repositories.postgres_repo import PostgresRepository
from tests.unit.test_connection_selector_population import FakePG, make, req, uci


class QuerySpyPostgres:
    """Use the real repository flag-expansion path; only SQL execution is a spy."""

    def __init__(self, profiled_id: str) -> None:
        self.repo = object.__new__(PostgresRepository)
        self.repo._execute_query = self.execute
        self.profiled_id = profiled_id
        self.batches: list[list[str]] = []

    def execute(self, _sql: str, params: dict) -> list[dict]:
        candidates = list(params["candidate_ids"])
        self.batches.append(candidates)
        if self.profiled_id in candidates:
            return [{"series_id": self.profiled_id, "has_frequency_profile": True, "has_bounds": False}]
        return []

    def query_selector_profile_flags(self, module: str, ids: list[str]) -> dict:
        return self.repo.query_selector_profile_flags(module, ids)

    def iter_selector_profile_identity_batches(self, module: str):
        # New compact seam fixture; the retained method above remains measurable independently.
        assert module == "conn"
        self.batches.append([self.profiled_id])
        yield [{"series_id": self.profiled_id, "has_bounds": False, "has_frequency_profile": True}]


def test_real_flag_expansion_stage_timing_and_global_profile_correlation() -> None:
    # Distinct input identities, with the trained sibling only in the final batch.
    ids = [uci(1, 2, str(1000 + i), "80") for i in range(2001)]
    spy = QuerySpyPostgres(ids[-1])
    population = make([])[0]
    population._postgres = spy
    population._stats = {"flag_queries": 0}
    began = time.perf_counter()
    profiled, frequency = population._profile_bases(ids)
    elapsed = time.perf_counter() - began
    print(
        "P8_FIXTURE_STAGE "
        + json.dumps(
            {
                "raw_ids": len(ids),
                "profile_identities": 1,
                "outer_flag_calls": population._stats["flag_queries"],
                "actual_sql_calls": len(spy.batches),
                "largest_sql_candidate_array": max(map(len, spy.batches)),
                "profile_stage_seconds": elapsed,
                "measurement_kind": "isolated-real-code-fixture",
            }
        )
    )
    assert profiled and profiled == frequency
    assert all(len(batch) <= 250 for batch in spy.batches)


def test_global_count_disjoint_pages_and_last_batch_profile_are_preserved() -> None:
    ids = [uci(i + 1, i + 2, "80", "443") for i in range(601)]
    pg = FakePG(profiled={ids[-1]}, frequency=[ids[-1]])
    population = make(ids, pg)[0]
    began = time.perf_counter()
    first = population.page(req(limit=50, offset=0))
    second = population.page(req(limit=50, offset=50))
    repeat = population.page(req(limit=50, offset=0))
    print(
        "P8_FIXTURE_PAGES "
        + json.dumps(
            {
                "total": first.total,
                "flag_calls_after_three_pages": len(pg.flag_batches),
                "seconds": time.perf_counter() - began,
                "measurement_kind": "synthetic-page-oracle",
            }
        )
    )
    assert first.total == second.total == repeat.total == len(ids)
    assert [i.series_id for i in first.items] == [i.series_id for i in repeat.items]
    assert not {i.series_id for i in first.items} & {i.series_id for i in second.items}
    final = population.page(req(limit=50, offset=600))
    assert final.items[0].profiled and final.items[0].has_frequency_profile


def test_flag_failure_cannot_be_reported_as_unprofiled_green_page() -> None:
    population = make([uci(1, 2, "80", "443")], FakePG(fail_flags=True))[0]
    with pytest.raises(RuntimeError, match="flags down"):
        population.page(req())
