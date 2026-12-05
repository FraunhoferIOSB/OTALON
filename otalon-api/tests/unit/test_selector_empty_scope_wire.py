"""Explicit-empty alarm-group scope across the real HTTP query seam (synthetic, no live stores).

A local FastAPI app mounts the REAL selector router and the REAL request models. The
service behind it is a thin harness that runs the PRODUCTION scope loaders
(``ConnectionSelectorPopulation._load_alarm_scope``, ``SourceSelectorPopulation._load_alarm_scope``)
and the REAL ``SelectorAlarmService.alarm_page`` against a fake PostgreSQL that records the exact
scope argument. Only the identity verdict of the detail service is stubbed. No network, no data.

Contract:
* omitted ``alarm_group_ids``      -> PostgreSQL scope ``None`` (default first-50 window);
* explicit empty (wire ``['']``)   -> PostgreSQL scope ``[]`` (zero groups, no default, no badge);
* repeated UUIDs                   -> exact ordered UUID strings;
* mixed / repeated empty markers / invalid UUID -> 422 before any service or PG call.
"""

# mypy: disable-error-code="no-untyped-def,no-any-return,call-arg,arg-type,attr-defined,misc"

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from otalon_api.api.schemas.timeseries import (
    SelectorAlarmPageRequest,
    SelectorAlarmPageResponse,
    SelectorPageRequest,
    SelectorPageResponse,
)
from otalon_api.api.v1.series_selectors import router
from otalon_api.dependencies import get_selector_service
from otalon_api.services.selector_alarm_service import SelectorAlarmService
from otalon_api.services.selector_service import ConnectionSelectorPopulation
from otalon_api.services.selector_source_population import SourceSelectorPopulation, _Call

BASE = "/api/v1/timeseries/selectors"
PAGE, ALARM = f"{BASE}/page", f"{BASE}/alarm-page"
START = "2026-01-01T10:00:00Z"
STOP = "2026-01-01T11:00:00Z"
T0 = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(hours=1)
SOURCES = ("conn", "mac_traffic", "proto_traffic")
KEY = {
    "conn": "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/1000/80/Ethernet:IP:TCP",
    "mac_traffic": "aa:bb:cc:dd:ee:02",
    "proto_traffic": "Ethernet:IP",
}
GROUP_COUNT = 51
FIRST_WINDOW = 50


def gid(n: int) -> str:
    return str(UUID(int=n))


def make_groups(source: str) -> list[dict[str, Any]]:
    """51 groups, all containing the selected key (group 51 lies outside the default first-50)."""
    return [
        {
            "id": gid(n),
            "module": source,
            "start_timestamp": T0 + timedelta(minutes=n),
            "end_timestamp": T0 + timedelta(minutes=n, seconds=30),
            "series_ids": [KEY[source]],
            "protocols": [],
            "primary_type": ["BoundViolation"],
            "enrichment": None,
            "is_active": True,
            "multi_type": False,
        }
        for n in range(1, GROUP_COUNT + 1)
    ]


class FakePostgres:
    """Records the exact scope argument and the ids it returned for every scope read."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.groups = make_groups(source)
        self.scope_calls: list[Any] = []
        self.returned: list[list[str]] = []

    def query_selector_alarm_scope(self, start: Any, stop: Any, group_ids: Any = None) -> list[dict[str, Any]]:
        self.scope_calls.append(group_ids)
        if group_ids is None:
            rows = self.groups[:FIRST_WINDOW]
        else:
            rows = [g for g in self.groups if g["id"] in group_ids]
        self.returned.append([g["id"] for g in rows])
        return [dict(g) for g in rows]

    def query_selector_direct_evidence(self, module: str, series_ids: list[str], start: Any, stop: Any) -> dict:
        return {s: {"features": ["f_direct"], "state": "BoundViolation", "rhythm_anomaly": False} for s in series_ids}

    def query_selector_review_evidence(self, **kwargs: Any) -> None:
        return None

    def query_selector_profile_flags(self, module: str, ids: list[str]) -> dict:
        return {}

    def iter_selector_metadata_batches(self, ips: Any = None, macs: Any = None) -> Any:
        return iter(())


class FakeResolver:
    def resolve_many(self, ids: list[str]) -> list[str]:
        return list(ids)


class Harness:
    """Service double that routes into the production scope loaders and alarm service."""

    def __init__(self, source: str, pg: FakePostgres) -> None:
        self.pg = pg
        self.conn_scope: list[tuple[str, list[str]]] | None = None
        self.alarm = SelectorAlarmService(SimpleNamespace(), pg, SimpleNamespace(), None, FakeResolver())
        self.detail_stub = SimpleNamespace(detail=lambda r: SimpleNamespace(item=SimpleNamespace(protocol=None)))

    def load_page_scope(self, request: SelectorPageRequest) -> None:
        pg = self.pg
        if request.source == "conn":
            conn = ConnectionSelectorPopulation(SimpleNamespace(), pg, SimpleNamespace(), SimpleNamespace(), None)
            self.conn_scope = conn._load_alarm_scope(request)
            return
        population = SourceSelectorPopulation(SimpleNamespace(), pg, SimpleNamespace(), FakeResolver())
        call = _Call(
            request,
            request.source,
            request.source,
            "mac_address" if request.source == "mac_traffic" else "protocol",
            request.start.isoformat(),
            request.stop.isoformat(),
        )
        population._load_alarm_scope(call)

    def page(self, request: SelectorPageRequest) -> SelectorPageResponse:
        self.load_page_scope(request)
        return SelectorPageResponse(
            items=[],
            total=len(self.pg.returned[-1]),
            limit=request.limit,
            offset=request.offset,
            has_more=False,
            source=request.source,
            start=request.start,
            stop=request.stop,
            silent_profiled_total=0,
            work_scope="database_page",
        )

    def alarm_page(self, request: SelectorAlarmPageRequest) -> SelectorAlarmPageResponse | None:
        with patch.object(self.alarm, "_detail_service", return_value=self.detail_stub):
            return self.alarm.alarm_page(request)

    def detail(self, request: Any) -> Any:  # pragma: no cover - route not exercised
        raise AssertionError("detail is not part of this regression")


def build_client(harness: Harness) -> TestClient:
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_selector_service] = lambda: harness
    return TestClient(app, raise_server_exceptions=False)


def base_params(source: str, route: str) -> list[tuple[str, str]]:
    params = [("source", source), ("start", START), ("stop", STOP)]
    if route == ALARM:
        params.append(("series_id", KEY[source]))
    return params


# (label, repeated query values or None when omitted, expected PG scope argument)
SCOPES: list[tuple[str, list[str] | None, list[str] | None]] = [
    ("omitted", None, None),
    ("explicit-empty", [""], []),
    ("repeated", [gid(51), gid(3)], [gid(51), gid(3)]),
]


def expected_ids(pg_arg: list[str] | None) -> list[str]:
    if pg_arg is None:
        return [gid(n) for n in range(1, FIRST_WINDOW + 1)]
    return sorted(pg_arg, key=lambda g: int(UUID(g)))  # fake PG returns in group order


def with_scope(params: list[tuple[str, str]], values: list[str] | None) -> list[tuple[str, str]]:
    return params + [("alarm_group_ids", v) for v in values or []]


# ------------------------------------------------------------------ HTTP: page


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(("label", "wire", "pg_arg"), SCOPES, ids=[s[0] for s in SCOPES])
def test_http_page_scope_reaches_production_loader(
    source: str, label: str, wire: list[str] | None, pg_arg: list[str] | None
) -> None:
    pg = FakePostgres(source)
    harness = Harness(source, pg)
    response = build_client(harness).get(PAGE, params=with_scope(base_params(source, PAGE), wire))

    assert response.status_code == 200, response.text
    assert pg.scope_calls == [pg_arg]  # exactly one scope read with the exact argument
    assert pg.returned == [expected_ids(pg_arg)]
    body = response.json()
    assert body == {
        "items": [],
        "total": len(expected_ids(pg_arg)),
        "limit": 50,
        "offset": 0,
        "has_more": False,
        "source": source,
        "start": "2026-01-01T10:00:00Z",
        "stop": "2026-01-01T11:00:00Z",
        "silent_profiled_total": 0,
        "work_scope": "database_page",
    }
    if label == "explicit-empty":
        assert body["total"] == 0  # no default first-50 borrowed
        assert pg.scope_calls[0] == [] and pg.scope_calls[0] is not None
    if source == "conn":
        assert harness.conn_scope is not None
        assert [group_id for group_id, _ in harness.conn_scope] == expected_ids(pg_arg)


# ------------------------------------------------------------ HTTP: alarm page


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(("label", "wire", "pg_arg"), SCOPES, ids=[s[0] for s in SCOPES])
def test_http_alarm_page_scope_reaches_real_alarm_service(
    source: str, label: str, wire: list[str] | None, pg_arg: list[str] | None
) -> None:
    pg = FakePostgres(source)
    harness = Harness(source, pg)
    response = build_client(harness).get(ALARM, params=with_scope(base_params(source, ALARM), wire))

    assert response.status_code == 200, response.text
    assert pg.scope_calls == [pg_arg]
    ids = expected_ids(pg_arg)
    body = response.json()
    assert set(body) == {"items", "total", "limit", "offset", "has_more", "badge"}
    assert [item["group_id"] for item in body["items"]] == ids
    assert body["total"] == len(ids)
    assert (body["limit"], body["offset"], body["has_more"]) == (100, 0, False)
    if label == "explicit-empty":
        # Zero scope: nothing borrowed from the default window, no matching badge.
        assert body["items"] == [] and body["total"] == 0
        assert body["badge"] == {"features": [], "state": None}
    else:
        assert all(item["matching_series_id"] == KEY[source] for item in body["items"])
        assert all(item["features"] == ["f_direct"] for item in body["items"])
        assert body["badge"] == {"features": ["f_direct"], "state": "BoundViolation"}


# ------------------------------------------------------------ HTTP: malformed


MALFORMED: list[tuple[str, list[str]]] = [
    ("mixed-empty-and-uuid", ["", gid(1)]),
    ("mixed-uuid-and-empty", [gid(1), ""]),
    ("repeated-empty-markers", ["", ""]),
    ("invalid-uuid", ["not-a-uuid"]),
    ("whitespace-marker", [" "]),
]


@pytest.mark.unit
@pytest.mark.parametrize("route", [PAGE, ALARM])
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(("label", "values"), MALFORMED, ids=[m[0] for m in MALFORMED])
def test_http_malformed_scope_is_422_with_zero_scope_reads(
    source: str, route: str, label: str, values: list[str]
) -> None:
    pg = FakePostgres(source)
    harness = Harness(source, pg)
    response = build_client(harness).get(route, params=with_scope(base_params(source, route), values))

    assert response.status_code == 422, label
    assert pg.scope_calls == []
    assert pg.returned == []


# ------------------------------------------------------------- direct models


DIRECT_FORMS: list[tuple[str, dict[str, Any], list[str] | None]] = [
    ("omitted", {}, None),
    ("empty-list", {"alarm_group_ids": []}, []),
    ("wire-marker", {"alarm_group_ids": [""]}, []),
    ("uuids", {"alarm_group_ids": [UUID(gid(51)), UUID(gid(3))]}, [gid(51), gid(3)]),
]


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(("label", "kwargs", "pg_arg"), DIRECT_FORMS, ids=[f[0] for f in DIRECT_FORMS])
def test_direct_page_model_forms_reach_production_loader(
    source: str, label: str, kwargs: dict[str, Any], pg_arg: list[str] | None
) -> None:
    pg = FakePostgres(source)
    harness = Harness(source, pg)
    request = SelectorPageRequest(source=source, start=T0, stop=T1, **kwargs)  # type: ignore[arg-type]

    harness.load_page_scope(request)

    assert pg.scope_calls == [pg_arg]
    assert pg.returned == [expected_ids(pg_arg)]
    assert ("alarm_group_ids" in request.model_fields_set) is (label != "omitted")
    if label in ("empty-list", "wire-marker"):
        assert request.alarm_group_ids == []
        assert pg.returned == [[]]


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize(("label", "kwargs", "pg_arg"), DIRECT_FORMS, ids=[f[0] for f in DIRECT_FORMS])
def test_direct_alarm_model_forms_reach_real_alarm_service(
    source: str, label: str, kwargs: dict[str, Any], pg_arg: list[str] | None
) -> None:
    pg = FakePostgres(source)
    harness = Harness(source, pg)
    request = SelectorAlarmPageRequest(
        source=source, series_id=KEY[source], start=T0, stop=T1, **kwargs  # type: ignore[arg-type]
    )

    page = harness.alarm_page(request)

    assert page is not None
    assert pg.scope_calls == [pg_arg]
    ids = expected_ids(pg_arg)
    assert [item.group_id for item in page.items] == ids
    assert page.total == len(ids)
    if label in ("empty-list", "wire-marker"):
        assert page.items == [] and page.total == 0
        assert page.badge.features == [] and page.badge.state is None
    else:
        assert page.badge.features == ["f_direct"] and page.badge.state == "BoundViolation"


@pytest.mark.unit
@pytest.mark.parametrize("model", [SelectorPageRequest, SelectorAlarmPageRequest])
@pytest.mark.parametrize(("label", "values"), MALFORMED, ids=[m[0] for m in MALFORMED])
def test_direct_models_reject_malformed_scope(model: type, label: str, values: list[str]) -> None:
    from pydantic import ValidationError

    extra = {"series_id": KEY["conn"]} if model is SelectorAlarmPageRequest else {}
    with pytest.raises(ValidationError):
        model(source="conn", start=T0, stop=T1, alarm_group_ids=values, **extra)
