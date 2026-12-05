"""HTTP contract tests for additive Bound Review bounded-view routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from otalon_api.dependencies import get_detection_readiness_service
from otalon_api.main import app


class _BoundedViews:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def bounded_series_page(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if kwargs.get("view", "page") == "summary":
            return {
                "total": 1,
                "state_counts": {"NoBounds": 0, "BoundViolation": 1, "OK": 0},
                "event_count": 2,
                "nobounds_count": 0,
            }
        if kwargs.get("view") == "groups":
            return {"items": [], "total": 0, "limit": kwargs["limit"], "offset": kwargs["offset"], "has_more": False}
        return {
            "items": [
                {
                    "module": "conn",
                    "series_id": "10.0.0.1/1234/10.0.0.2/443/6",
                    "state": "BoundViolation",
                    "has_bounds": True,
                    "violation_count": 2,
                    "nobounds_count": 0,
                    "affected_features": ["packet_count"],
                    "ok": False,
                }
            ],
            "total": 1,
            "limit": kwargs["limit"],
            "offset": kwargs["offset"],
            "has_more": False,
        }

    def bounded_series_detail(self, **kwargs: Any) -> dict[str, Any] | None:
        self.calls.append(kwargs)
        if kwargs["series_id"] == "missing":
            return None
        return {
            "item": {
                "module": kwargs["module"],
                "series_id": kwargs["series_id"],
                "state": "OK",
                "has_bounds": True,
                "violation_count": 0,
                "nobounds_count": 0,
                "affected_features": [],
                "ok": True,
            },
            "available_features": ["packet_count"],
            "current_bounds": {"lower_bounds": {"packet_count": 1}, "upper_bounds": {"packet_count": 10}},
            "feature_event_counts": {"packet_count": 0},
        }

    def bounded_series_events(self, **kwargs: Any) -> dict[str, Any] | None:
        self.calls.append(kwargs)
        if kwargs["series_id"] == "missing":
            return None
        return {
            "module": kwargs["module"],
            "series_id": kwargs["series_id"],
            "items": [],
            "total": 0,
            "limit": kwargs["limit"],
            "offset": kwargs["offset"],
            "has_more": False,
        }


@pytest.fixture()
def bounded_client(api_client: TestClient) -> Any:
    service = _BoundedViews()
    app.dependency_overrides[get_detection_readiness_service] = lambda: service
    try:
        yield api_client, service
    finally:
        app.dependency_overrides.pop(get_detection_readiness_service, None)


def test_page_forwards_filters_and_returns_compact_rows(bounded_client: Any) -> None:
    client, service = bounded_client
    response = client.get(
        "/api/v1/operations/bounds/page",
        params=[
            ("module", "conn"),
            ("states", "NoBounds"),
            ("states", "BoundViolation"),
            ("since", "2026-11-01T00:00:00Z"),
            ("from", "2026-12-01T00:00:00.123456+02:00"),
            ("to", "2026-12-02T00:00:00Z"),
            ("sort", "latest_event_ts"),
            ("direction", "desc"),
            ("limit", "1"),
            ("offset", "0"),
        ],
    )
    assert response.status_code == 200
    assert response.json()["items"][0]["series_id"] == "10.0.0.1/1234/10.0.0.2/443/6"
    assert "current_bounds" not in response.json()["items"][0]
    call = service.calls[0]
    assert call["module"] == "conn"
    assert call["states"] == ["NoBounds", "BoundViolation"]
    assert call["since"] == datetime(2026, 11, 30, 22, 0, 0, 123456, tzinfo=timezone.utc)
    assert call["until"] == datetime(2026, 12, 2, tzinfo=timezone.utc)
    assert call["sort"] == "latest_event_ts"


def test_summary_ignores_states_and_group_route_keeps_them(bounded_client: Any) -> None:
    client, service = bounded_client
    summary = client.get("/api/v1/operations/bounds/summary", params={"module": "conn", "q": "edge"})
    groups = client.get("/api/v1/operations/bounds/groups", params=[("states", "OK"), ("states", "NoBounds")])
    assert summary.status_code == 200
    assert summary.json()["state_counts"]["BoundViolation"] == 1
    assert service.calls[0]["states"] is None
    assert groups.status_code == 200
    assert service.calls[1]["states"] == ["OK", "NoBounds"]


def test_detail_and_events_use_query_identity_and_report_missing_as_404(bounded_client: Any) -> None:
    client, service = bounded_client
    identifier = "192.0.2.1/12345/198.51.100.2/443/6"
    detail = client.get("/api/v1/operations/bounds/detail", params={"module": "conn", "series_id": identifier})
    events = client.get(
        "/api/v1/operations/bounds/events", params={"module": "conn", "series_id": identifier, "limit": 500}
    )
    absent = client.get("/api/v1/operations/bounds/detail", params={"module": "conn", "series_id": "missing"})
    assert detail.status_code == 200
    assert detail.json()["item"]["series_id"] == identifier
    assert detail.json()["current_bounds"]["lower_bounds"] == {"packet_count": 1}
    assert events.status_code == 200
    assert events.json()["series_id"] == identifier
    assert events.json()["limit"] == 500
    assert absent.status_code == 404
    assert service.calls[0]["series_id"] == identifier


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("/api/v1/operations/bounds/page", {"limit": 251}),
        ("/api/v1/operations/bounds/page", {"limit": 0}),
        ("/api/v1/operations/bounds/page", {"offset": -1}),
        ("/api/v1/operations/bounds/page", {"sort": "raw_sql"}),
        ("/api/v1/operations/bounds/page", {"direction": "sideways"}),
        ("/api/v1/operations/bounds/page", {"states": ["NoBounds", "NoBounds"]}),
        ("/api/v1/operations/bounds/page", {"states": ["NoBounds", "OK", "BoundViolation", "OK"]}),
        ("/api/v1/operations/bounds/page", {"q": "q" * 201}),
        ("/api/v1/operations/bounds/events", {"module": "conn", "series_id": "id", "limit": 501}),
        ("/api/v1/operations/bounds/events", {"module": "conn", "series_id": "id", "offset": -1}),
        ("/api/v1/operations/bounds/detail", {"module": "conn", "series_id": "x" * 513}),
        ("/api/v1/operations/bounds/page", {"to": "2026-12-01T00:00:00Z"}),
        ("/api/v1/operations/bounds/page", {"from": "2026-12-01T00:00:00", "to": "2026-12-02T00:00:00Z"}),
    ],
)
def test_invalid_caps_sort_state_and_window_are_rejected(
    bounded_client: Any, path: str, params: dict[str, Any]
) -> None:
    client, service = bounded_client
    response = client.get(path, params=params)
    assert response.status_code in {400, 422}
    assert service.calls == []


def test_from_overrides_since_and_equal_or_reversed_window_is_bad_request(bounded_client: Any) -> None:
    client, service = bounded_client
    response = client.get(
        "/api/v1/operations/bounds/page",
        params={"from": "2026-12-01T00:00:00Z", "since": "2026-11-01T00:00:00Z", "to": "2026-12-01T00:00:00Z"},
    )
    assert response.status_code == 400
    assert service.calls == []


def test_new_routes_remain_authenticated(api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from otalon_api.settings import Settings

    monkeypatch.setattr("otalon_api.middleware.auth.get_settings", lambda: Settings(admin_api_key="unit-secret"))
    client = TestClient(app, raise_server_exceptions=False)
    response = client.get("/api/v1/operations/bounds/page")
    assert response.status_code == 401
