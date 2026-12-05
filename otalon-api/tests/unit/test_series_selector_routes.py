"""Synthetic route tests for the additive selector page/detail/alarm-page routes.

No live PostgreSQL/InfluxDB, fixtures or credentials: the selector service is replaced
through ``app.dependency_overrides`` by a recording fake, except in the dedicated DI tests
which replace only the five injected inputs (and the ``SelectorService`` constructor
seen by ``otalon_api.dependencies``) to prove the real dependency graph.
"""

# mypy: disable-error-code="no-untyped-def,no-any-return,call-arg,arg-type,attr-defined,misc"

from __future__ import annotations

import asyncio
import inspect
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from otalon_common.auth import UserRole

from otalon_api import dependencies
from otalon_api.api.schemas.timeseries import (
    SelectedAlarmBadge,
    SelectedAlarmSummary,
    SelectorAlarmPageResponse,
    SelectorDetailResponse,
    SelectorItem,
    SelectorPageResponse,
)
from otalon_api.dependencies import get_selector_service
from otalon_api.domain.netcap.models import ALL_FEATURES, MAC_FEATURES, PROTO_FEATURES
from otalon_api.main import app
from otalon_api.middleware.session_auth import SESSION_COOKIE_NAME
from otalon_api.repositories.identity_repo import UserEntry
from otalon_api.services.selector_service import SelectorAlarmGroupNotFound
from otalon_api.settings import Settings

BASE = "/api/v1/timeseries/selectors"
PAGE, DETAIL, ALARM = f"{BASE}/page", f"{BASE}/detail", f"{BASE}/alarm-page"
START = "2026-01-01T00:00:00Z"
STOP = "2026-01-02T00:00:00Z"
SOURCES = ("conn", "mac_traffic", "proto_traffic")
SENTINEL = "SENTINEL_PRIVATE_SQL_9f3a"
FIRST_FEATURE = {"conn": ALL_FEATURES[0], "mac_traffic": MAC_FEATURES[0], "proto_traffic": PROTO_FEATURES[0]}
SOURCE_SORT = {"conn": "port", "mac_traffic": "name", "proto_traffic": "protocol"}
WINDOW = {"start": START, "stop": STOP}


def _uuids(count: int) -> list[str]:
    return [str(uuid.UUID(int=i + 1)) for i in range(count)]


def _item(source: str = "conn", series_id: str = "k/1", **over: Any) -> SelectorItem:
    data: dict[str, Any] = {
        "module": source,
        "series_id": series_id,
        "timeseries_id": series_id,
        "series_display": None,
        "display_label": series_id,
        "presence": "live",
        "profiled": True,
        "has_frequency_profile": False,
        "state": "normal",
        "is_wildcard": False,
        "member_count": 1,
        "collapsed_port_count": None,
        "rule_trained": False,
        "source_ip": None,
        "source_mac": None,
        "destination_ip": None,
        "destination_mac": None,
        "source_label": None,
        "destination_label": None,
        "protocol": None,
        "port": None,
        "name": None,
        "ip": None,
    }
    data.update(over)
    return SelectorItem(**data)


def _page_response(source: str = "conn", **over: Any) -> SelectorPageResponse:
    data: dict[str, Any] = {
        "items": [_item(source), _item(source, "k/2", state="anomaly", presence="silent")],
        "total": 7,
        "limit": 50,
        "offset": 0,
        "has_more": True,
        "source": source,
        "start": datetime(2026, 1, 1, tzinfo=UTC),
        "stop": datetime(2026, 1, 2, tzinfo=UTC),
        "silent_profiled_total": 3,
        "work_scope": "global_grouping_scan",
    }
    data.update(over)
    return SelectorPageResponse(**data)


def _detail_response(source: str = "conn") -> SelectorDetailResponse:
    return SelectorDetailResponse(item=_item(source, "d/1"), work_scope="global_metadata_scan")


def _alarm_response(**over: Any) -> SelectorAlarmPageResponse:
    data: dict[str, Any] = {
        "items": [
            SelectedAlarmSummary(
                group_id=_uuids(1)[0],
                module="conn",
                start_timestamp=datetime(2026, 1, 1, 1, tzinfo=UTC),
                end_timestamp=None,
                primary_type="Bound",
                matching_series_id="k/1",
                features=["f1"],
                state="BoundViolation",
                rhythm_anomaly=False,
            )
        ],
        "total": 321,
        "limit": 100,
        "offset": 0,
        "has_more": True,
        "badge": SelectedAlarmBadge(features=["f1", "f2"], state="NoBounds"),
    }
    data.update(over)
    return SelectorAlarmPageResponse(**data)


class FakeSelectorService:
    """Recording stand-in for the request-local SelectorService."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.page_result: Any = _page_response()
        self.detail_result: Any = _detail_response()
        self.alarm_result: Any = _alarm_response()
        self.error: BaseException | None = None

    def _run(self, name: str, request: Any, result: Any) -> Any:
        self.calls.append((name, request))
        if self.error is not None:
            raise self.error
        return result

    def page(self, request: Any) -> Any:
        return self._run("page", request, self.page_result)

    def detail(self, request: Any) -> Any:
        return self._run("detail", request, self.detail_result)

    def alarm_page(self, request: Any) -> Any:
        return self._run("alarm_page", request, self.alarm_result)


@pytest.fixture()
def fake() -> Iterator[FakeSelectorService]:
    service = FakeSelectorService()
    previous = app.dependency_overrides.get(get_selector_service)
    app.dependency_overrides[get_selector_service] = lambda: service
    try:
        yield service
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_selector_service, None)
        else:
            app.dependency_overrides[get_selector_service] = previous


def _page_params(source: str = "conn", **over: Any) -> list[tuple[str, str]]:
    params: dict[str, Any] = {"source": source, **WINDOW}
    params.update(over)
    return _flatten(params)


def _flatten(params: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key, value in params.items():
        if isinstance(value, (list, tuple)):
            out.extend((key, str(v)) for v in value)
        elif isinstance(value, bool):
            out.append((key, "true" if value else "false"))
        else:
            out.append((key, str(value)))
    return out


def _detail_params(source: str = "conn", series_id: str = "k/1", **over: Any) -> list[tuple[str, str]]:
    return _flatten({"source": source, "series_id": series_id, **WINDOW, **over})


def _alarm_params(source: str = "conn", series_id: str = "k/1", **over: Any) -> list[tuple[str, str]]:
    return _flatten({"source": source, "series_id": series_id, **WINDOW, **over})


# --------------------------------------------------------------------- success


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
def test_page_exact_response_and_forwarding(api_client: TestClient, fake: FakeSelectorService, source: str) -> None:
    fake.page_result = _page_response(source)
    ids = _uuids(2)
    params = _page_params(
        source,
        nonzero=True,
        fields=[FIRST_FEATURE[source]],
        q="needle",
        alarm_group_id=ids[0],
        alarm_group_ids=ids,
        include_silent_profiled=True,
        state="anomaly",
        sort=SOURCE_SORT[source],
        direction="desc",
        limit=20,
        offset=40,
        **({"source_q": "s", "destination_q": "d", "protocol_q": "p"} if source == "conn" else {}),
    )
    response = api_client.get(PAGE, params=params)
    assert response.status_code == 200
    assert response.json() == fake.page_result.model_dump(mode="json")
    assert set(response.json()) == {
        "items",
        "total",
        "limit",
        "offset",
        "has_more",
        "source",
        "start",
        "stop",
        "silent_profiled_total",
        "work_scope",
    }
    [(name, request)] = fake.calls
    assert name == "page"
    assert request.source == source
    assert request.nonzero is True
    assert request.fields == [FIRST_FEATURE[source]]
    assert request.q == "needle"
    assert str(request.alarm_group_id) == ids[0]
    assert [str(g) for g in request.alarm_group_ids] == ids
    assert request.include_silent_profiled is True
    assert request.state == "anomaly"
    assert request.sort == SOURCE_SORT[source]
    assert request.direction == "desc"
    assert (request.limit, request.offset) == (20, 40)
    if source == "conn":
        assert (request.source_q, request.destination_q, request.protocol_q) == ("s", "d", "p")


@pytest.mark.unit
def test_page_defaults(api_client: TestClient, fake: FakeSelectorService) -> None:
    assert api_client.get(PAGE, params=_page_params()).status_code == 200
    request = fake.calls[0][1]
    assert (request.limit, request.offset) == (50, 0)
    assert request.nonzero is False and request.include_silent_profiled is False
    assert request.fields == [] and request.alarm_group_ids == [] and request.alarm_group_id is None
    assert request.state is None and request.sort == "identity" and request.direction == "asc"
    assert "alarm_group_ids" not in request.model_fields_set


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
def test_detail_exact_response_and_forwarding(api_client: TestClient, fake: FakeSelectorService, source: str) -> None:
    fake.detail_result = _detail_response(source)
    response = api_client.get(DETAIL, params=_detail_params(source, "ident-1"))
    assert response.status_code == 200
    assert response.json() == fake.detail_result.model_dump(mode="json")
    assert set(response.json()) == {"item", "work_scope"}
    [(name, request)] = fake.calls
    assert (name, request.source, request.series_id) == ("detail", source, "ident-1")


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
def test_alarm_page_exact_response_and_forwarding(
    api_client: TestClient, fake: FakeSelectorService, source: str
) -> None:
    response = api_client.get(ALARM, params=_alarm_params(source, "ident-1", alarm_group_ids=_uuids(2)))
    assert response.status_code == 200
    # Badge covers the whole scope (total 321 > one page); preserved verbatim.
    assert response.json() == fake.alarm_result.model_dump(mode="json")
    assert set(response.json()) == {"items", "total", "limit", "offset", "has_more", "badge"}
    assert response.json()["badge"] == {"features": ["f1", "f2"], "state": "NoBounds"}
    [(name, request)] = fake.calls
    assert (name, request.source, request.series_id) == ("alarm_page", source, "ident-1")
    assert [str(g) for g in request.alarm_group_ids] == _uuids(2)


@pytest.mark.unit
def test_alarm_page_default_empty_scope_not_explicit(api_client: TestClient, fake: FakeSelectorService) -> None:
    assert api_client.get(ALARM, params=_alarm_params()).status_code == 200
    request = fake.calls[0][1]
    assert request.alarm_group_ids == [] and (request.limit, request.offset) == (100, 0)


# ------------------------------------------------------- limits / pagination


@pytest.mark.unit
@pytest.mark.parametrize(
    ("route", "maximum", "default"),
    [(PAGE, 250, 50), (ALARM, 500, 100)],
)
def test_limit_default_and_maximum(
    api_client: TestClient, fake: FakeSelectorService, route: str, maximum: int, default: int
) -> None:
    make = _page_params if route == PAGE else _alarm_params
    assert api_client.get(route, params=make(limit=maximum)).status_code == 200
    assert fake.calls[-1][1].limit == maximum
    assert api_client.get(route, params=make()).status_code == 200
    assert fake.calls[-1][1].limit == default
    n = len(fake.calls)
    for bad in (0, maximum + 1, -1):
        assert api_client.get(route, params=make(limit=bad)).status_code == 422
    assert api_client.get(route, params=make(offset=-1)).status_code == 422
    assert len(fake.calls) == n


@pytest.mark.unit
def test_high_offset_empty_page_keeps_true_totals(api_client: TestClient, fake: FakeSelectorService) -> None:
    fake.page_result = _page_response(items=[], total=7, offset=1000, has_more=False)
    response = api_client.get(PAGE, params=_page_params(offset=1000))
    assert response.status_code == 200
    body = response.json()
    assert body["items"] == [] and body["total"] == 7 and body["offset"] == 1000 and body["has_more"] is False
    fake.alarm_result = _alarm_response(items=[], total=321, offset=900, has_more=False)
    body = api_client.get(ALARM, params=_alarm_params(offset=900)).json()
    assert body["items"] == [] and body["total"] == 321 and body["badge"]["state"] == "NoBounds"


# ------------------------------------------------------------ repeated params


@pytest.mark.unit
def test_repeated_fields_and_scope_forwarded_as_lists(api_client: TestClient, fake: FakeSelectorService) -> None:
    fields = [ALL_FEATURES[0], ALL_FEATURES[1]]
    ids = _uuids(2)
    assert api_client.get(PAGE, params=_page_params(fields=fields, alarm_group_ids=ids)).status_code == 200
    request = fake.calls[0][1]
    assert request.fields == fields
    assert [str(g) for g in request.alarm_group_ids] == ids
    assert "alarm_group_ids" in request.model_fields_set
    assert api_client.get(ALARM, params=_alarm_params(alarm_group_ids=ids)).status_code == 200
    assert [str(g) for g in fake.calls[1][1].alarm_group_ids] == ids


@pytest.mark.unit
def test_scope_cap_250_accepted_251_rejected(api_client: TestClient, fake: FakeSelectorService) -> None:
    for route, make in ((PAGE, _page_params), (ALARM, _alarm_params)):
        ok = api_client.get(route, params=make(alarm_group_ids=_uuids(250)))
        assert ok.status_code == 200
        assert len(fake.calls[-1][1].alarm_group_ids) == 250
    n = len(fake.calls)
    for route, make in ((PAGE, _page_params), (ALARM, _alarm_params)):
        assert api_client.get(route, params=make(alarm_group_ids=_uuids(251))).status_code == 422
    assert len(fake.calls) == n


# ------------------------------------------------------------------ time rules


@pytest.mark.unit
@pytest.mark.parametrize(
    ("start", "stop"),
    [
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.500Z"),
        ("2026-01-01T00:00:00.250Z", "2026-01-01T00:00:00.750Z"),
        ("2026-01-01T00:00:00", "2026-03-01T00:00:00Z"),
        ("2025-12-01T00:00:00Z", "2026-03-01T00:00:00"),
        ("2026-01-01T00:00:00", "2026-03-01T00:00:00"),
    ],
)
def test_valid_time_forms_forward(api_client: TestClient, fake: FakeSelectorService, start: str, stop: str) -> None:
    window = {"start": start, "stop": stop}
    assert api_client.get(PAGE, params=_page_params(**window)).status_code == 200
    assert api_client.get(DETAIL, params=_detail_params(**window)).status_code == 200
    assert api_client.get(ALARM, params=_alarm_params(**window)).status_code == 200
    assert [c[0] for c in fake.calls] == ["page", "detail", "alarm_page"]
    assert all(c[1].start != c[1].stop for c in fake.calls)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("start", "stop"),
    [
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("2026-01-01T00:00:00.500Z", "2026-01-01T00:00:00Z"),
        ("not-a-time", STOP),
    ],
)
def test_invalid_time_is_422_before_service(
    api_client: TestClient, fake: FakeSelectorService, start: str, stop: str
) -> None:
    window = {"start": start, "stop": stop}
    for route, make in ((PAGE, _page_params), (DETAIL, _detail_params), (ALARM, _alarm_params)):
        response = api_client.get(route, params=make(**window))
        assert response.status_code == 422
    assert fake.calls == []


@pytest.mark.unit
@pytest.mark.parametrize("missing", ["source", "start", "stop"])
def test_missing_required_is_422(api_client: TestClient, fake: FakeSelectorService, missing: str) -> None:
    for route, make in ((PAGE, _page_params), (DETAIL, _detail_params), (ALARM, _alarm_params)):
        params = [(k, v) for k, v in make() if k != missing]
        assert api_client.get(route, params=params).status_code == 422
    for route in (DETAIL, ALARM):
        params = [(k, v) for k, v in _detail_params() if k != "series_id"]
        assert api_client.get(route, params=params).status_code == 422
    assert fake.calls == []


# --------------------------------------------------------- validation rejects


def _reject_cases() -> list[tuple[str, list[tuple[str, str]]]]:
    cases: list[tuple[str, list[tuple[str, str]]]] = [
        ("page-unknown-source", _page_params("nope")),
        ("page-unknown-sort", _page_params(sort="nope")),
        ("page-bad-direction", _page_params(direction="up")),
        ("page-bad-state", _page_params(state="bad")),
        ("page-unknown-field", _page_params(fields=["not_a_feature"])),
        ("page-33-fields", _page_params(fields=[ALL_FEATURES[0]] * 33)),
        ("page-bad-uuid", _page_params(alarm_group_id="not-a-uuid")),
        ("page-bad-scope-uuid", _page_params(alarm_group_ids=["not-a-uuid"])),
        ("page-q-201", _page_params(q="x" * 201)),
        ("page-source-q-201", _page_params(source_q="x" * 201)),
        ("page-destination-q-201", _page_params(destination_q="x" * 201)),
        ("page-protocol-q-201", _page_params(protocol_q="x" * 201)),
        ("page-offset-negative", _page_params(offset=-1)),
        ("detail-unknown-source", _detail_params("nope")),
        ("detail-empty-id", _detail_params(series_id="")),
        ("detail-513-id", _detail_params(series_id="x" * 513)),
        ("alarm-unknown-source", _alarm_params("nope")),
        ("alarm-empty-id", _alarm_params(series_id="")),
        ("alarm-513-id", _alarm_params(series_id="x" * 513)),
        ("alarm-bad-scope-uuid", _alarm_params(alarm_group_ids=["nope"])),
    ]
    # source-specific sorts and conn-only column filters
    cases.append(("conn-sort-name", _page_params("conn", sort="name")))
    cases.append(("mac-sort-protocol", _page_params("mac_traffic", sort="protocol")))
    cases.append(("mac-sort-port", _page_params("mac_traffic", sort="port")))
    cases.append(("proto-sort-port", _page_params("proto_traffic", sort="port")))
    cases.append(("proto-sort-name", _page_params("proto_traffic", sort="name")))
    for src in ("mac_traffic", "proto_traffic"):
        for key in ("source_q", "destination_q", "protocol_q"):
            cases.append((f"{src}-{key}", _page_params(src, **{key: "x"})))
    cases.append(("mac-conn-field", _page_params("mac_traffic", fields=["not_a_mac_feature"])))
    return cases


@pytest.mark.unit
@pytest.mark.parametrize(("label", "params"), _reject_cases(), ids=[c[0] for c in _reject_cases()])
def test_invalid_requests_are_422_without_service_call(
    api_client: TestClient, fake: FakeSelectorService, label: str, params: list[tuple[str, str]]
) -> None:
    if label.startswith("detail"):
        route = DETAIL
    elif label.startswith("alarm"):
        route = ALARM
    else:
        route = PAGE
    response = api_client.get(route, params=params)
    assert response.status_code == 422, label
    assert fake.calls == []
    assert SENTINEL not in response.text


@pytest.mark.unit
def test_exact_key_with_slash_percent_quote_is_unchanged(api_client: TestClient, fake: FakeSelectorService) -> None:
    key = "a/b%25/c'd\"e f/ "
    assert api_client.get(DETAIL, params=_detail_params(series_id=key)).status_code == 200
    assert api_client.get(ALARM, params=_alarm_params(series_id=key)).status_code == 200
    assert [c[1].series_id for c in fake.calls] == [key, key]
    # a 512-character key is the maximum accepted length, untrimmed
    long_key = " " + "k" * 510 + " "
    assert api_client.get(DETAIL, params=_detail_params(series_id=long_key)).status_code == 200
    assert fake.calls[-1][1].series_id == long_key


# ------------------------------------------------------------------ 404 / 500


@pytest.mark.unit
def test_none_results_are_404(api_client: TestClient, fake: FakeSelectorService) -> None:
    fake.detail_result = None
    fake.alarm_result = None
    detail = api_client.get(DETAIL, params=_detail_params())
    alarm = api_client.get(ALARM, params=_alarm_params())
    assert detail.status_code == 404 and alarm.status_code == 404
    assert "items" not in alarm.json() and "item" not in detail.json()


@pytest.mark.unit
def test_selected_group_not_found_is_404(api_client: TestClient, fake: FakeSelectorService) -> None:
    fake.error = SelectorAlarmGroupNotFound(f"alarm group {SENTINEL}")
    response = api_client.get(PAGE, params=_page_params(alarm_group_id=_uuids(1)[0]))
    assert response.status_code == 404
    assert SENTINEL not in response.text
    assert len(fake.calls) == 1


@pytest.mark.unit
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
@pytest.mark.parametrize("error", [RuntimeError, ValueError, KeyError, OSError])
def test_producer_failure_is_sanitized_500(
    api_client: TestClient, fake: FakeSelectorService, route: str, error: type[Exception]
) -> None:
    fake.error = error(f"SELECT * FROM {SENTINEL} password=hunter2")
    make = {PAGE: _page_params, DETAIL: _detail_params, ALARM: _alarm_params}[route]
    response = api_client.get(route, params=make())
    assert response.status_code == 500
    assert SENTINEL not in response.text and "hunter2" not in response.text and "SELECT" not in response.text
    body = response.json()
    assert isinstance(body["detail"], str) and body["detail"]
    assert "items" not in body and "item" not in body and "total" not in body


# ------------------------------------------------------------------ threading


@pytest.mark.unit
@pytest.mark.parametrize(
    ("route", "make", "method"),
    [(PAGE, _page_params, "page"), (DETAIL, _detail_params, "detail"), (ALARM, _alarm_params, "alarm_page")],
)
def test_service_method_runs_via_to_thread_with_same_request(
    api_client: TestClient, fake: FakeSelectorService, monkeypatch: pytest.MonkeyPatch, route: str, make, method: str
) -> None:
    seen: list[tuple[Any, tuple[Any, ...]]] = []
    original = asyncio.to_thread

    async def spy(func, /, *args, **kwargs):
        seen.append((func, args))
        return await original(func, *args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", spy)
    assert api_client.get(route, params=make()).status_code == 200
    spied = [s for s in seen if getattr(s[0], "__self__", None) is fake]
    assert len(spied) == 1
    func, args = spied[0]
    assert func == getattr(fake, method)
    assert len(args) == 1 and args[0] is fake.calls[0][1]
    assert fake.calls[0][0] == method


# ------------------------------------------------------------------------- DI


class _RecordingSelectorService:
    instances: list[_RecordingSelectorService] = []

    def __init__(self, *args: Any) -> None:
        self.args = args
        self.requests: list[Any] = []
        _RecordingSelectorService.instances.append(self)

    def page(self, request: Any) -> SelectorPageResponse:
        self.requests.append(request)
        return _page_response()


@pytest.mark.unit
def test_get_selector_service_declares_resolved_depends() -> None:
    parameters = inspect.signature(get_selector_service).parameters
    expected = {
        "influx_repo": dependencies.get_influx_repo,
        "postgres_repo": dependencies.get_postgres_repo,
        "settings": dependencies.get_settings,
        "aggregation_service": dependencies.get_aggregation_service,
        "proto_resolver": dependencies.get_proto_hash_resolver,
    }
    assert list(parameters) == list(expected)
    for name, provider in expected.items():
        assert parameters[name].default.dependency is provider


@pytest.mark.unit
def test_real_di_graph_passes_all_five_resolved_objects_request_local(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    objects: dict[Callable[..., Any], Any] = {
        dependencies.get_influx_repo: object(),
        dependencies.get_postgres_repo: object(),
        dependencies.get_settings: Settings(admin_api_key="di-test-not-a-secret"),
        dependencies.get_aggregation_service: object(),
        dependencies.get_proto_hash_resolver: object(),
    }
    _RecordingSelectorService.instances = []
    monkeypatch.setattr(dependencies, "SelectorService", _RecordingSelectorService)
    resolver_before = dependencies._proto_hash_resolver
    saved = dict(app.dependency_overrides)
    for provider, obj in objects.items():
        app.dependency_overrides[provider] = (lambda o: lambda: o)(obj)
    try:
        assert api_client.get(PAGE, params=_page_params()).status_code == 200
        assert api_client.get(PAGE, params=_page_params()).status_code == 200
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(saved)
    first, second = _RecordingSelectorService.instances
    assert first is not second
    assert list(first.args) == list(objects.values())
    assert all(a is b for a, b in zip(first.args, objects.values(), strict=True))
    assert all(a is b for a, b in zip(second.args, objects.values(), strict=True))
    assert len(first.requests) == 1 and len(second.requests) == 1
    assert dependencies._proto_hash_resolver is resolver_before
    assert not any(type(a).__name__ == "Depends" for a in first.args)


# ------------------------------------------------------- registration/OpenAPI


@pytest.mark.unit
def test_application_registers_exactly_three_get_routes_once() -> None:
    routes = [r for r in app.routes if getattr(r, "path", "").startswith(BASE)]
    assert sorted(r.path for r in routes) == sorted([PAGE, DETAIL, ALARM])
    assert all(r.methods == {"GET"} for r in routes)
    # new routes come before the existing timeseries router catch-all-free routes
    paths = [getattr(r, "path", "") for r in app.routes]
    assert paths.index(PAGE) < paths.index("/api/v1/timeseries/data-extent")


@pytest.mark.unit
def test_openapi_has_three_get_operations_with_query_params_only() -> None:
    app.openapi_schema = None
    paths = {p: item for p, item in app.openapi()["paths"].items() if p.startswith(BASE)}
    assert set(paths) == {PAGE, DETAIL, ALARM}
    for item in paths.values():
        assert set(item) == {"get"}
        operation = item["get"]
        assert "requestBody" not in operation
        assert operation["parameters"]
        assert all(p["in"] == "query" for p in operation["parameters"])
    page_params = {p["name"]: p for p in paths[PAGE]["get"]["parameters"]}
    alarm_params = {p["name"]: p for p in paths[ALARM]["get"]["parameters"]}
    detail_params = {p["name"]: p for p in paths[DETAIL]["get"]["parameters"]}
    for params in (page_params, alarm_params):
        assert "alarm_group_ids" in params
    assert "fields" in page_params
    assert set(detail_params) == {"source", "series_id", "start", "stop"}

    def _is_array(parameter: dict[str, Any]) -> bool:
        schema = parameter["schema"]
        return schema.get("type") == "array" or any(s.get("type") == "array" for s in schema.get("anyOf", []))

    assert _is_array(page_params["fields"])
    assert _is_array(page_params["alarm_group_ids"])
    assert _is_array(alarm_params["alarm_group_ids"])


@pytest.mark.unit
@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
def test_non_get_cannot_reach_service(
    api_client: TestClient, fake: FakeSelectorService, route: str, method: str
) -> None:
    response = getattr(api_client, method)(route, params=_page_params())
    assert response.status_code in {401, 403, 405}
    assert fake.calls == []


# ----------------------------------------------------------------------- auth

OP_KEY = "synthetic-operator-key"
VIEW_KEY = "synthetic-viewer-key"
ROLE_KEYS = f"ops:operator:{OP_KEY},watcher:viewer:{VIEW_KEY}"


def _settings(*, admin_key: str = "", allowed: str = "") -> Settings:
    settings = Settings(admin_api_key=admin_key)
    settings.otalon_api_allowed_keys = allowed
    return settings


def _user(role: UserRole = UserRole.VIEWER) -> UserEntry:
    return UserEntry(
        id=1,
        username="viewer",
        password_hash="hash",  # noqa: S106 - fabricated
        role=role,
        must_change_password=False,
        disabled=False,
        last_login_at=None,
    )


@pytest.mark.unit
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
def test_auth_denies_anonymous_and_wrong_key(fake: FakeSelectorService, route: str) -> None:
    make = {PAGE: _page_params, DETAIL: _detail_params, ALARM: _alarm_params}[route]
    with (
        patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)),
        patch("otalon_api.middleware.session_auth.get_session_repo") as get_repo,
    ):
        get_repo.return_value.validate_and_touch.return_value = None
        client = TestClient(app, raise_server_exceptions=False)
        assert client.get(route, params=make()).status_code == 401
        assert client.get(route, params=make(), headers={"X-API-Key": "wrong"}).status_code == 401
    assert fake.calls == []


@pytest.mark.unit
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
def test_auth_unconfigured_registry_is_503(fake: FakeSelectorService, route: str) -> None:
    make = {PAGE: _page_params, DETAIL: _detail_params, ALARM: _alarm_params}[route]
    with patch("otalon_api.middleware.auth.get_settings", return_value=_settings()):
        client = TestClient(app, headers={"X-API-Key": ""}, raise_server_exceptions=False)
        assert client.get(route, params=make()).status_code == 503
    assert fake.calls == []


@pytest.mark.unit
@pytest.mark.parametrize("key", [VIEW_KEY, OP_KEY])
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
def test_auth_viewer_and_operator_keys_may_read(fake: FakeSelectorService, route: str, key: str) -> None:
    make = {PAGE: _page_params, DETAIL: _detail_params, ALARM: _alarm_params}[route]
    with patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)):
        client = TestClient(app, headers={"X-API-Key": key}, raise_server_exceptions=False)
        response = client.get(route, params=make())
    assert response.status_code == 200
    assert len(fake.calls) == 1
    assert key not in response.text


@pytest.mark.unit
@pytest.mark.parametrize("route", [PAGE, DETAIL, ALARM])
def test_auth_fabricated_valid_session_get_passes_through(fake: FakeSelectorService, route: str) -> None:
    make = {PAGE: _page_params, DETAIL: _detail_params, ALARM: _alarm_params}[route]
    session_repo = MagicMock()
    session_repo.validate_and_touch.return_value = _user()
    with (
        patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)),
        patch("otalon_api.middleware.session_auth.get_session_repo", return_value=session_repo),
    ):
        client = TestClient(app, raise_server_exceptions=False)
        client.cookies.set(SESSION_COOKIE_NAME, "synthetic-session")
        response = client.get(route, params=make())
    assert response.status_code == 200
    assert len(fake.calls) == 1


@pytest.mark.unit
@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("explicit", [False, True])
def test_http_scope_reaches_production_population_with_exact_omission_semantics(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch, source: str, explicit: bool
) -> None:
    """Cross the HTTP query seam into each actual population scope loader."""
    from types import SimpleNamespace

    from otalon_api.services.selector_service import ConnectionSelectorPopulation
    from otalon_api.services.selector_source_population import SourceSelectorPopulation, _Call

    pg = MagicMock()
    pg.query_selector_alarm_scope.return_value = []
    service = FakeSelectorService()
    group = _uuids(51)[-1]
    expected = [group] if explicit else None

    def page(request: Any) -> SelectorPageResponse:
        if source == "conn":
            conn = ConnectionSelectorPopulation(MagicMock(), pg, SimpleNamespace(), MagicMock(), MagicMock())
            conn._load_alarm_scope(request)
        else:
            population = SourceSelectorPopulation(MagicMock(), pg, SimpleNamespace(), MagicMock())
            population._load_alarm_scope(
                _Call(request, source, source, "protocol", request.start.isoformat(), request.stop.isoformat())
            )
        service.calls.append(("page", request))
        return _page_response(source)

    monkeypatch.setattr(service, "page", page)
    monkeypatch.setitem(app.dependency_overrides, get_selector_service, lambda: service)
    response = api_client.get(PAGE, params=_page_params(source, **({"alarm_group_ids": [group]} if explicit else {})))
    assert response.status_code == 200
    assert len(service.calls) == 1
    assert pg.query_selector_alarm_scope.call_count == 1
    assert pg.query_selector_alarm_scope.call_args.args[2] == expected
    assert ("alarm_group_ids" in service.calls[0][1].model_fields_set) is explicit
