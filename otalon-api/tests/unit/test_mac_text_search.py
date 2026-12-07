"""Focused bounded-path tests for literal MAC selector text search."""

from __future__ import annotations

from typing import Any

import pytest

from otalon_api.services.selector_metadata import SelectorMetadata

from .test_mac_proto_selector_population import (
    GROUP_A,
    FakeInflux,
    FakePostgres,
    _capture_sql,
    build,
    mac_group,
    make_request,
)


def _device(
    device_id: int,
    mac: str,
    *,
    name: str | None = None,
    ip: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return (
        {"id": device_id, "hostname": name, "product_name": None, "device_family": None},
        [{"mac_address": mac, "ipv4_address": ip}],
    )


def test_metadata_reverse_search_omits_candidate_filters_not_explicit_empty_scope() -> None:
    class Repository:
        def iter_selector_metadata_batches(self, ips=None, macs=None):
            assert ips is None and macs is None
            yield (
                [{"id": 1, "hostname": "target"}],
                {1: [{"mac_address": "a0:00:00:00:00:02", "ipv4_address": "192.168.0.41"}]},
            )

    assert SelectorMetadata(Repository()).matching_mac_keys("192.168.0.41") == ["a0:00:00:00:00:02"]


def test_empty_query_uses_database_page_and_silent_total_stays_unfiltered() -> None:
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04"], mac=True)
    pg = FakePostgres(profiles=["aa:00:00:00:00:02", "aa:00:00:00:00:08"])

    response = build(influx, pg).page(make_request("mac_traffic", q=""))

    assert response.work_scope == "database_page"
    assert response.total == 2
    assert response.silent_profiled_total == 1
    assert "q" not in influx.calls[0]
    assert all("metadata_match_mac_ids" not in call for call in influx.calls if call.get("allowed_ids") is not None)


@pytest.mark.parametrize(
    ("needle", "matched_id"),
    [
        ("192.168.0.77", "aa:00:00:00:00:02"),
        ("North Wing", "aa:00:00:00:00:04"),
        ("b0:00:00:00:00:06", "b0:00:00:00:00:06"),
    ],
)
def test_metadata_and_mac_matches_are_found_outside_first_page(needle: str, matched_id: str) -> None:
    ids = [f"aa:00:00:00:01:{n:02x}" for n in range(60)] + [
        "aa:00:00:00:00:02",
        "aa:00:00:00:00:04",
        "b0:00:00:00:00:06",
    ]
    pg = FakePostgres(
        devices=[
            _device(1, "aa:00:00:00:00:02", name="South", ip="192.168.0.77"),
            _device(2, "aa:00:00:00:00:04", name="North Wing", ip="192.168.0.4"),
        ]
    )
    response = build(FakeInflux(ids, mac=True), pg).page(make_request("mac_traffic", q=needle, limit=5))

    assert response.work_scope == "database_page"
    assert response.total == 1
    assert [item.series_id for item in response.items] == [matched_id]


def test_first_winner_controls_search_and_match_overlap_deduplicates() -> None:
    mac = "aa:00:00:00:00:02"
    pg = FakePostgres(
        devices=[
            _device(1, mac, name=None, ip="192.168.0.2"),
            _device(2, mac, name="later Needle", ip="192.168.0.99"),
            _device(3, "aa:00:00:00:00:04", name="Needle device", ip="192.168.0.4"),
        ]
    )
    influx = FakeInflux([mac, "aa:00:00:00:00:04"], mac=True)
    pop = build(influx, pg)

    no_late_winner = pop.page(make_request("mac_traffic", q="later Needle"))
    overlap = pop.page(make_request("mac_traffic", q="192.168.0.4"))

    assert no_late_winner.total == 0
    assert overlap.total == 1
    assert [item.series_id for item in overlap.items] == ["aa:00:00:00:00:04"]


def test_case_and_spaces_are_literal_and_padded_metadata_mac_does_not_match_trimmed_series() -> None:
    pg = FakePostgres(
        devices=[
            _device(1, "aa:00:00:00:00:02", name="A MiXeD Name B", ip="192.168.0.2"),
            _device(2, " aa:00:00:00:00:04 ", name="Padded Device", ip="192.168.0.4"),
        ]
    )
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04"], mac=True)
    pop = build(influx, pg)

    spaced = pop.page(make_request("mac_traffic", q=" mixed name "))
    padded = pop.page(make_request("mac_traffic", q="Padded Device"))

    assert [item.series_id for item in spaced.items] == ["aa:00:00:00:00:02"]
    assert padded.total == 0


def test_selected_alarm_group_is_anded_with_text_search_and_silent_count_is_independent() -> None:
    group = mac_group(GROUP_A, ["aa:00:00:00:00:02"])
    pg = FakePostgres(
        profiles=["aa:00:00:00:00:02", "aa:00:00:00:00:08"],
        groups=[group],
        devices=[
            _device(1, "aa:00:00:00:00:02", name="Needle selected"),
            _device(2, "aa:00:00:00:00:04", name="Needle not selected"),
        ],
    )
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04"], mac=True)

    response = build(influx, pg).page(make_request("mac_traffic", q="Needle", alarm_group_id=GROUP_A))

    assert response.total == 1
    assert [item.series_id for item in response.items] == ["aa:00:00:00:00:02"]
    assert response.silent_profiled_total == 1
    assert all("metadata_match_mac_ids" not in call for call in influx.calls if call.get("allowed_ids") is not None)


def test_metadata_candidate_overflow_falls_back_to_exact_global_scan() -> None:
    devices = [_device(n, f"aa:00:00:01:{n // 256:02x}:{n % 256:02x}", name="Overflow") for n in range(1, 252)]
    ids = [f"aa:00:00:01:{n // 256:02x}:{n % 256:02x}" for n in range(1, 252)]
    influx = FakeInflux(ids, mac=True)

    response = build(influx, FakePostgres(devices=devices)).page(make_request("mac_traffic", q="Overflow", limit=10))

    assert response.work_scope == "global_metadata_scan"
    assert response.total == 251
    assert len(response.items) == 10
    assert all("metadata_match_mac_ids" not in call for call in influx.calls)


@pytest.mark.parametrize("needle", ["%", "_", "O'Reilly"])
def test_sql_text_search_uses_literal_quoted_predicate_before_count(needle: str) -> None:
    sql = _capture_sql(q=needle, metadata_match_mac_ids=["aa:00:00:00:00:02"])

    assert "(POSITION(LOWER(" in sql
    assert " OR LOWER(series_id) IN ('aa:00:00:00:00:02'))" in sql
    assert sql.index("(POSITION(LOWER(") < sql.index(", counted AS")
    if needle == "%":
        assert "LOWER('%')" in sql
    elif needle == "_":
        assert "LOWER('_')" in sql
    else:
        assert "LOWER('O''Reilly')" in sql


def test_sql_metadata_match_validation_and_selected_predicate_are_bounded_and_anded() -> None:
    sql = _capture_sql(q="text", metadata_match_mac_ids=["aa:00:00:00:00:02"], selected_mac_ids=["bb:00:00:00:00:04"])
    assert "(POSITION(LOWER('text') IN LOWER(series_id)) > 0 OR LOWER(series_id) IN ('aa:00:00:00:00:02'))" in sql
    assert "AND LOWER(series_id) IN ('bb:00:00:00:00:04')" in sql
    with pytest.raises(ValueError):
        _capture_sql(metadata_match_mac_ids=["aa:00:00:00:00:02"] * 251, q="text")
    with pytest.raises(ValueError):
        _capture_sql(measurement="proto_traffic", id_tag="protocol", metadata_match_mac_ids=["id"], q="text")


def test_search_predicate_is_part_of_eligible_relation_before_count_and_page() -> None:
    sql = _capture_sql(q="Needle", metadata_match_mac_ids=["aa:00:00:00:00:02"])

    eligible_start = sql.index("eligible AS (SELECT series_id FROM normalized WHERE")
    assert (
        eligible_start
        < sql.index("(POSITION(LOWER('Needle')")
        < sql.index("counted AS (SELECT COUNT(*) AS total FROM eligible)")
    )
    assert sql.index("counted AS") < sql.index("paged AS")
