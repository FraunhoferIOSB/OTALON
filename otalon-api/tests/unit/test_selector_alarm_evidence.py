"""Unit tests for selected-key alarm evidence (deterministic fakes, no live stores)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest

from otalon_api.api.schemas.timeseries import SelectorAlarmPageRequest
from otalon_api.services.selector_alarm_service import SelectorAlarmService

T0 = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
STOP = T0 + timedelta(hours=1)

A = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/1000/80/Ethernet:IP:TCP"
B = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/2000/80/Ethernet:IP:TCP"
WILD = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/*/80/Ethernet:IP:TCP"
REV = "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.168.0.2/192.168.0.1/80/1000/Ethernet:IP:TCP"
OTHER = "02:00:00:00:00:09/02:00:00:00:00:08/0/6/192.168.0.9/192.168.0.8/1/2/Ethernet:IP:TCP"
MAC = "aa:bb:cc:dd:ee:02"


def gid(n: int) -> str:
    return str(UUID(int=n))


def group(
    n: int,
    series_ids: list[str],
    module: str = "conn",
    start: datetime = T0,
    end: datetime | None = None,
    enrichment: Any = None,
    active: bool = True,
) -> dict[str, Any]:
    return {
        "id": gid(n),
        "module": module,
        "start_timestamp": start,
        "end_timestamp": end if end is not None else start + timedelta(minutes=5),
        "series_ids": series_ids,
        "primary_type": ["BoundViolation"],
        "enrichment": enrichment,
        "is_active": active,
        "multi_type": module == "multi",
    }


class FakePostgres:
    def __init__(self, groups: list[dict[str, Any]]) -> None:
        self.groups = groups
        self.scope_calls: list[Any] = []
        self.direct: dict[tuple[str, str], dict[str, Any]] = {}
        self.review: dict[tuple[str, str], dict[str, Any]] = {}
        self.direct_calls: list[tuple[str, list[str], datetime, datetime]] = []
        self.review_calls: list[dict[str, Any]] = []
        self.identity = {"has_bounds": False, "has_frequency_profile": False}
        self.fail_review = False
        self.fail_direct = False

    def query_selector_alarm_scope(self, start: Any, stop: Any, group_ids: Any = None) -> list[dict[str, Any]]:
        self.scope_calls.append(group_ids)
        if group_ids is None:
            return [dict(g) for g in self.groups[:50]]
        return [dict(g) for g in self.groups if g["id"] in group_ids]

    def query_selector_exact_identity(self, module: str, series_id: str) -> dict[str, bool]:
        return dict(self.identity)

    def query_selector_profile_flags(self, module: str, ids: list[str]) -> dict[str, dict[str, bool]]:
        return {}

    def iter_selector_metadata_batches(self, ips: Any = None, macs: Any = None) -> Any:
        return iter(())

    def query_selector_direct_evidence(
        self, module: str, series_ids: list[str], start: datetime, stop: datetime
    ) -> dict[str, dict[str, Any]]:
        if self.fail_direct:
            raise RuntimeError("direct failed")
        self.direct_calls.append((module, list(series_ids), start, stop))
        return {s: self.direct[(module, s)] for s in series_ids if (module, s) in self.direct}

    def query_selector_review_evidence(self, **kwargs: Any) -> dict[str, Any] | None:
        if self.fail_review:
            raise RuntimeError("review failed")
        self.review_calls.append(kwargs)
        return self.review.get((kwargs["module"], kwargs["series_id"]))


class FakeInflux:
    def __init__(self, ids: list[str] | None = None) -> None:
        self.ids = ids or []

    def query_selector_distinct_page(self, **kwargs: Any) -> Any:
        return SimpleNamespace(items=[i for i in self.ids if i in (kwargs.get("allowed_ids") or [])], total=0)


class FakeResolver:
    def resolve_many(self, ids: list[str]) -> list[str]:
        return list(ids)


def make(postgres: FakePostgres, influx: FakeInflux | None = None) -> SelectorAlarmService:
    return SelectorAlarmService(influx or FakeInflux(), postgres, SimpleNamespace(), None, FakeResolver())


def req(source: str, series_id: str, **kw: Any) -> SelectorAlarmPageRequest:
    return SelectorAlarmPageRequest(source=source, series_id=series_id, start=T0, stop=STOP, **kw)  # type: ignore[arg-type]


def stub_detail(service: SelectorAlarmService, monkeypatch: pytest.MonkeyPatch, protocol: str | None = None) -> None:
    """Identity is covered by the real detail service in MAC tests; conn/proto stub only its verdict."""
    fake = SimpleNamespace(detail=lambda r: SimpleNamespace(item=SimpleNamespace(protocol=protocol)))
    monkeypatch.setattr(service, "_detail_service", lambda groups: fake)


# ----------------------------------------------------------------- scope/identity


def test_scoped_detail_service_uses_already_read_groups() -> None:
    pg = FakePostgres([group(1, [A])])
    service = make(pg)
    groups = [group(7, [B])]
    scoped = service._detail_service(groups)
    assert scoped._alarm_scope(None) == groups  # type: ignore[arg-type]
    assert pg.scope_calls == []


def test_unknown_exact_mac_returns_none_even_when_sibling_matches() -> None:
    pg = FakePostgres([group(1, [MAC], module="mac_traffic")])
    # requested key is a different MAC: not in the loaded union, no bounds, no inventory
    assert make(pg).alarm_page(req("mac_traffic", "aa:bb:cc:dd:ee:03")) is None


def test_silent_known_mac_in_explicit_group51_is_eligible() -> None:
    groups = [group(i, [OTHER]) for i in range(1, 51)]
    groups.append(group(51, [MAC], module="mac_traffic", start=T0 - timedelta(minutes=30)))
    pg = FakePostgres(groups)
    svc = make(pg)
    assert svc.alarm_page(req("mac_traffic", MAC)) is None  # default scope is first 50 only
    page = svc.alarm_page(req("mac_traffic", MAC, alarm_group_ids=[UUID(gid(51))]))
    assert page is not None and page.total == 1
    assert pg.scope_calls[-1] == [gid(51)]  # exact supplied scope, no union with defaults
    assert page.items[0].group_id == gid(51)


def test_default_scope_passes_none_and_explicit_stringifies() -> None:
    pg = FakePostgres([group(1, [MAC], module="mac_traffic")])
    svc = make(pg)
    svc.alarm_page(req("mac_traffic", MAC))
    svc.alarm_page(req("mac_traffic", MAC, alarm_group_ids=[]))
    svc.alarm_page(req("mac_traffic", MAC, alarm_group_ids=[UUID(gid(1))]))
    assert pg.scope_calls == [None, [], [gid(1)]]


def test_mac_case_and_orientation_use_unchanged_matcher() -> None:
    pg = FakePostgres([group(1, [MAC.upper()], module="mac_traffic")])
    pg.identity = {"has_bounds": True, "has_frequency_profile": False}
    page = make(pg).alarm_page(req("mac_traffic", MAC))
    assert page is not None
    # exact-string matcher: different case is not a match for the MAC source
    assert page.total == 0


# ---------------------------------------------------------------------- matching


def test_conn_wildcard_reverse_and_nontransitive(monkeypatch: pytest.MonkeyPatch) -> None:
    groups = [
        group(1, [A, B]),  # expands to include WILD; A matches directly
        group(2, [REV]),  # reverse orientation of A
        group(3, [WILD]),  # wildcard matches concrete A via base key
        group(4, [OTHER]),
    ]
    pg = FakePostgres(groups)
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    assert [i.group_id for i in page.items] == [gid(1), gid(2), gid(3)]
    assert page.items[0].matching_series_id == A
    assert page.items[1].matching_series_id == REV
    assert page.total == 3


def test_first_member_without_evidence_is_not_replaced_by_later_sibling(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A, WILD, B])])
    pg.direct[("conn", WILD)] = {"features": ["packet_count"], "state": "BoundViolation", "rhythm_anomaly": False}
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    item = page.items[0]
    assert item.matching_series_id == A
    assert item.features == [] and item.state is None
    assert [c[1] for c in pg.direct_calls] == [[A]]


def test_proto_hash_and_display_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, ["Ethernet:IP"], module="proto_traffic"), group(2, ["123"], module="proto_traffic")])
    svc = make(pg)
    stub_detail(svc, monkeypatch, protocol="Ethernet:IP")
    page = svc.alarm_page(req("proto_traffic", "123"))
    assert page is not None
    assert [(i.group_id, i.matching_series_id) for i in page.items] == [(gid(1), "Ethernet:IP"), (gid(2), "123")]


# ---------------------------------------------------------------------- evidence


def test_direct_features_suppress_all_fallback_across_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    enrichment = {"mac": [{"series_id": MAC, "module": "mac_traffic"}], "proto": [{"series_id": "9"}]}
    pg = FakePostgres([group(1, [A], module="multi", enrichment=enrichment)])
    pg.direct[("mac_traffic", A)] = {"features": ["b_feat"], "state": "BoundViolation", "rhythm_anomaly": True}
    pg.direct[("conn", A)] = {"features": ["a_feat"], "state": None, "rhythm_anomaly": False}
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    item = page.items[0]
    assert item.features == ["a_feat", "b_feat"] and item.state == "BoundViolation" and item.rhythm_anomaly is True
    assert [c[0] for c in pg.direct_calls] == ["mac_traffic", "conn"]  # entries in order, entry w/o module guessed not
    assert pg.review_calls == []


def test_direct_nobounds_and_rhythm_preserved_without_features_then_fallback_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pg = FakePostgres([group(1, [A])])
    pg.direct[("conn", A)] = {"features": [], "state": "NoBounds", "rhythm_anomaly": True}
    pg.review[("conn", A)] = {"features": ["packet_count"], "state": "OK", "has_bounds": True, "nobounds_count": 0}
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    item = svc.alarm_page(req("conn", A)).items[0]  # type: ignore[union-attr]
    assert item.features == ["packet_count"]
    assert item.state == "NoBounds"  # NoBounds dominates
    assert item.rhythm_anomaly is True
    assert len(pg.review_calls) == 1


@pytest.mark.parametrize(
    "row,state,features",
    [
        (
            {"features": ["x"], "state": "BoundViolation", "has_bounds": True, "nobounds_count": 0},
            "BoundViolation",
            ["x"],
        ),
        ({"features": [], "state": "OK", "has_bounds": True, "nobounds_count": 0}, None, []),
        ({"features": [], "state": "OK", "has_bounds": False, "nobounds_count": 0}, "NoBounds", []),
        ({"features": ["x"], "state": "OK", "has_bounds": True, "nobounds_count": 2}, "NoBounds", ["x"]),
        ({"features": "notalist", "state": "OK", "has_bounds": True, "nobounds_count": 0}, None, []),
        (None, None, []),
    ],
)
def test_fallback_projection(
    monkeypatch: pytest.MonkeyPatch, row: dict[str, Any] | None, state: str | None, features: list[str]
) -> None:
    pg = FakePostgres([group(1, [A])])
    if row is not None:
        pg.review[("conn", A)] = row
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    item = svc.alarm_page(req("conn", A)).items[0]  # type: ignore[union-attr]
    assert (item.state, item.features, item.rhythm_anomaly) == (state, features, False)


def test_slash_conn_added_for_multi_and_unsupported_modules_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    enrichment = {"mac": [{"series_id": MAC, "module": "netcap"}, {"series_id": "x", "module": "other"}]}
    pg = FakePostgres([group(1, [A], module="multi", enrichment=enrichment)])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    svc.alarm_page(req("conn", A))
    assert [c[0] for c in pg.direct_calls] == ["conn"]  # netcap->conn deduplicated; "other" unsupported


def test_nonmulti_netcap_maps_to_conn(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A], module="netcap")])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    assert [c[0] for c in pg.direct_calls] == ["conn"]
    assert page.items[0].module == "netcap"


def test_point_alarm_direct_is_inclusive_and_fallback_widens_exactly_one_ms(monkeypatch: pytest.MonkeyPatch) -> None:
    point = T0 + timedelta(seconds=1, microseconds=250000)
    pg = FakePostgres([group(1, [A], start=point, end=point), group(2, [A], start=T0, end=T0 + timedelta(seconds=1))])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    svc.alarm_page(req("conn", A))
    assert pg.direct_calls[0][2:] == (point, point)
    assert pg.review_calls[0]["window_from"] == point
    assert pg.review_calls[0]["window_to"] == point + timedelta(milliseconds=1)
    assert pg.direct_calls[1][2:] == (T0, T0 + timedelta(seconds=1))
    assert pg.review_calls[1]["window_to"] == T0 + timedelta(seconds=1)  # ordinary window not widened


def test_open_group_uses_request_stop_for_direct_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    open_group = group(1, [A])
    open_group["end_timestamp"] = None
    pg = FakePostgres([open_group])
    pg.direct[("conn", A)] = {"features": ["a_feat"], "state": "BoundViolation", "rhythm_anomaly": False}
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    assert page.items[0].features == ["a_feat"] and page.items[0].state == "BoundViolation"
    assert page.badge.features == ["a_feat"] and page.badge.state == "BoundViolation"
    assert pg.direct_calls == [("conn", [A], T0, STOP)]
    assert pg.review_calls == []


def test_naive_timestamps_follow_time_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    naive = datetime(2026, 1, 1, 11, 0)
    pg = FakePostgres([group(1, [A], start=naive, end=naive)])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    svc.alarm_page(req("conn", A))
    start = pg.direct_calls[0][2]
    assert start.tzinfo is not None
    assert start == datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)  # Europe/Berlin local policy


def test_query_errors_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A])])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    pg.fail_review = True
    with pytest.raises(RuntimeError, match="review failed"):
        svc.alarm_page(req("conn", A))
    pg.fail_review, pg.fail_direct = False, True
    with pytest.raises(RuntimeError, match="direct failed"):
        svc.alarm_page(req("conn", A))


# ------------------------------------------------------------------- page/badge


def test_badge_and_total_cover_all_groups_before_page_slice(monkeypatch: pytest.MonkeyPatch) -> None:
    groups = [group(i, [A], start=T0 + timedelta(minutes=i)) for i in range(1, 4)]
    pg = FakePostgres(groups)
    pg.direct[("conn", A)] = {"features": ["zeta", "alpha"], "state": "BoundViolation", "rhythm_anomaly": False}
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A, limit=1, offset=1))
    assert page is not None
    assert (page.total, len(page.items), page.has_more) == (3, 1, True)
    assert page.items[0].group_id == gid(2)
    assert page.badge.features == ["alpha", "zeta"] and page.badge.state == "BoundViolation"
    beyond = svc.alarm_page(req("conn", A, limit=5, offset=10))
    assert beyond is not None
    assert (beyond.total, beyond.items, beyond.has_more) == (3, [], False)
    assert beyond.badge.features == ["alpha", "zeta"]


def test_badge_union_order_and_nobounds_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A]), group(2, [A], active=False)])
    seq = iter(
        [
            {"features": ["b"], "state": "BoundViolation", "rhythm_anomaly": False},
            {"features": ["a"], "state": "NoBounds", "rhythm_anomaly": False},
        ]
    )
    pg.query_selector_direct_evidence = lambda module, series_ids, start, stop: {series_ids[0]: next(seq)}  # type: ignore[method-assign]
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    assert [i.group_id for i in page.items] == [gid(1), gid(2)]  # order and inactive preserved
    assert page.badge.features == ["b", "a"]  # group order of sorted entries, JS Set order
    assert page.badge.state == "NoBounds"


def test_no_evidence_groups_counted_and_state_null(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A])])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None and page.total == 1
    assert page.badge.features == [] and page.badge.state is None


def test_one_candidate_per_read_and_no_payload_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = FakePostgres([group(1, [A, B, WILD])])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    page = svc.alarm_page(req("conn", A))
    assert page is not None
    assert all(len(c[1]) == 1 for c in pg.direct_calls)
    assert all(c["series_id"] == A for c in pg.review_calls)
    assert set(page.items[0].model_dump()) == {
        "group_id",
        "module",
        "start_timestamp",
        "end_timestamp",
        "primary_type",
        "matching_series_id",
        "features",
        "state",
        "rhythm_anomaly",
    }
    assert not hasattr(pg, "query_anomalies")


def test_service_does_not_mutate_scope_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    g = group(1, [A])
    pg = FakePostgres([g])
    svc = make(pg)
    stub_detail(svc, monkeypatch)
    before = dict(g)
    svc.alarm_page(req("conn", A))
    assert g == before
