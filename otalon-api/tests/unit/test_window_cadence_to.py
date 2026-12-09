"""Regression coverage for Cadence Review's exclusive ``until`` read bound."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from otalon_api.api.v1.frequency import router
from otalon_api.dependencies import get_frequency_service
from otalon_api.middleware.auth import require_operator_api_key
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.frequency_service import FrequencyService

UTC = timezone.utc
SINCE = datetime(2026, 11, 30, 23, 0, tzinfo=UTC)
UNTIL = datetime(2026, 12, 3, 11, 0, tzinfo=UTC)


def _repo_with_capture(rows=None):
    repository = PostgresRepository.__new__(PostgresRepository)
    captured = []

    def execute(sql, params=None):
        captured.append((sql, params))
        return list(rows or [])

    repository._execute_query = execute
    return repository, captured


@pytest.mark.parametrize(
    ("method_name", "anomaly_type", "count_column"),
    [
        ("count_recent_absence_anomalies", "AbsenceAnomaly", "absence_count"),
        ("count_recent_frequency_anomalies", "FrequencyAnomaly", "frequency_count"),
    ],
)
def test_recent_counts_emit_both_inclusive_and_exclusive_bounds(method_name, anomaly_type, count_column):
    repository, captured = _repo_with_capture(
        [{"series_id": "duplicate-series", count_column: 2}]
    )

    result = getattr(repository, method_name)(
        "conn", ["duplicate-series", "duplicate-series"], SINCE, until=UNTIL
    )

    assert result == {"duplicate-series": 2}
    assert len(captured) == 1
    sql, params = captured[0]
    assert "module = %(module)s" in sql
    assert "series_id = ANY(%(series_ids)s)" in sql
    assert "anomaly_type = '" + anomaly_type + "'" in sql
    assert "start_ts >= %(since)s" in sql
    assert "start_ts < %(until)s" in sql
    assert sql.index("start_ts < %(until)s") < sql.index("GROUP BY series_id")
    assert params == {
        "module": "conn",
        "since": SINCE,
        "until": UNTIL,
        "series_ids": ["duplicate-series", "duplicate-series"],
    }


@pytest.mark.parametrize(
    "method_name",
    ["count_recent_absence_anomalies", "count_recent_frequency_anomalies"],
)
def test_recent_count_until_only_and_legacy_omit_unprovided_bounds(method_name):
    repository, captured = _repo_with_capture([])

    getattr(repository, method_name)("conn", ["series"], until=UNTIL)
    until_sql, until_params = captured.pop()
    assert "start_ts < %(until)s" in until_sql
    assert "start_ts >= %(since)s" not in until_sql
    assert until_params == {"module": "conn", "series_ids": ["series"], "until": UNTIL}

    getattr(repository, method_name)("conn", ["series"])
    legacy_sql, legacy_params = captured.pop()
    assert "start_ts < %(until)s" not in legacy_sql
    assert "start_ts >= %(since)s" not in legacy_sql
    assert "until" not in legacy_params
    assert "since" not in legacy_params


def test_count_window_boundaries_match_independent_half_open_oracle():
    instants = [
        SINCE - timedelta(microseconds=1),
        SINCE,
        UNTIL - timedelta(microseconds=1),
        UNTIL,
        UNTIL + timedelta(microseconds=1),
    ]
    expected = sum(SINCE <= instant < UNTIL for instant in instants)
    assert expected == 2

    repository, captured = _repo_with_capture([])
    repository.count_recent_absence_anomalies("conn", ["series"], SINCE, until=UNTIL)
    sql, _ = captured[0]
    assert "start_ts >= %(since)s" in sql
    assert "start_ts < %(until)s" in sql


def test_recent_event_sql_filters_exclusive_until_before_limit_and_keeps_legacy_shape():
    repository, captured = _repo_with_capture([])

    repository.query_recent_frequency_events("conn", "series/uci", SINCE, 51, until=UNTIL)

    sql, params = captured.pop()
    assert "module = %(module)s" in sql
    assert "series_id = %(series_id)s" in sql
    assert "start_ts >= %(since)s" in sql
    assert "start_ts < %(until)s" in sql
    assert sql.index("start_ts < %(until)s") < sql.index("ORDER BY start_ts DESC") < sql.index("LIMIT %(limit)s")
    assert params == {
        "module": "conn",
        "series_id": "series/uci",
        "limit": 51,
        "since": SINCE,
        "until": UNTIL,
    }

    repository.query_recent_frequency_events("conn", "series/uci", SINCE, 50)
    legacy_since_sql, legacy_since_params = captured.pop()
    assert "start_ts >= %(since)s" in legacy_since_sql
    assert "start_ts < %(until)s" not in legacy_since_sql
    assert "until" not in legacy_since_params
    assert legacy_since_params == {
        "module": "conn",
        "series_id": "series/uci",
        "limit": 50,
        "since": SINCE,
    }

    repository.query_recent_frequency_events("conn", "series/uci")
    legacy_all_sql, legacy_all_params = captured.pop()
    assert "start_ts >= %(since)s" not in legacy_all_sql
    assert "start_ts < %(until)s" not in legacy_all_sql
    assert "since" not in legacy_all_params
    assert "until" not in legacy_all_params

    repository.query_recent_frequency_events("conn", "series/uci", until=UNTIL)
    until_only_sql, until_only_params = captured.pop()
    assert "start_ts >= %(since)s" not in until_only_sql
    assert "start_ts < %(until)s" in until_only_sql
    assert until_only_params == {
        "module": "conn",
        "series_id": "series/uci",
        "limit": 50,
        "until": UNTIL,
    }


def test_event_window_boundaries_use_independent_half_open_oracle():
    instants = [
        SINCE - timedelta(microseconds=1),
        SINCE,
        UNTIL - timedelta(microseconds=1),
        UNTIL,
        UNTIL + timedelta(microseconds=1),
    ]
    expected = [instant for instant in instants if SINCE <= instant < UNTIL]
    assert expected == instants[1:3]

    repository, captured = _repo_with_capture([])
    repository.query_recent_frequency_events("conn", "series", SINCE, 51, until=UNTIL)
    sql, params = captured[0]
    assert "start_ts >= %(since)s" in sql
    assert "start_ts < %(until)s" in sql
    assert params["since"] == SINCE
    assert params["until"] == UNTIL


def test_frequency_service_propagates_until_and_preserves_truncation_limit():
    class Repository:
        def __init__(self):
            self.calls = []

        def query_recent_frequency_events(self, module, series_id, since=None, limit=50, until=None):
            self.calls.append((module, series_id, since, limit, until))
            return [
                {
                    "anomaly_type": "FrequencyAnomaly",
                    "start_ts": SINCE + timedelta(seconds=index),
                    "end_ts": SINCE + timedelta(seconds=index + 1),
                    "confidence": 0.9,
                }
                for index in range(limit)
            ]

    repository = Repository()
    service = FrequencyService(repository)  # type: ignore[arg-type]
    response = asyncio.run(service.get_events("conn", "series/uci", SINCE, 50, until=UNTIL))

    assert repository.calls == [("conn", "series/uci", SINCE, 51, UNTIL)]
    assert response.count == 50
    assert response.truncated is True


def test_frequency_service_passes_until_to_profile_anomaly_counts():
    class Repository:
        def __init__(self):
            self.calls = []

        def query_frequency_profiles(self, module, series_ids=None):
            return [{"module": module, "series_id": "series", "mean_interval": 5.0, "std_interval": 1.0}]

        def query_open_frequency_anomaly(self, module, series_id):
            return None

        def count_recent_absence_anomalies(self, module, series_ids, since=None, until=None):
            self.calls.append(("absence", module, list(series_ids), since, until))
            return {"series": 2}

        def count_recent_frequency_anomalies(self, module, series_ids, since=None, until=None):
            self.calls.append(("frequency", module, list(series_ids), since, until))
            return {"series": 3}

    repository = Repository()
    service = FrequencyService(repository)  # type: ignore[arg-type]
    responses = asyncio.run(service.list_profiles("conn", since=SINCE, until=UNTIL))

    assert repository.calls == [
        ("absence", "conn", ["series"], SINCE, UNTIL),
        ("frequency", "conn", ["series"], SINCE, UNTIL),
    ]
    assert responses[0].recent_absence_count == 2
    assert responses[0].recent_frequency_anomaly_count == 3


def test_get_profile_propagates_until_without_changing_series_resolution():
    class Repository:
        def __init__(self):
            self.calls = []

        def query_frequency_profiles(self, module, series_ids=None):
            return [{"module": module, "series_id": "resolved-series", "mean_interval": 5.0, "std_interval": 1.0}]

        def query_all_profiled_series_ids(self, module):
            return {"resolved-series"}

        def query_open_frequency_anomaly(self, module, series_id):
            return None

        def count_recent_absence_anomalies(self, module, series_ids, since=None, until=None):
            self.calls.append(("absence", module, list(series_ids), since, until))
            return {"resolved-series": 4}

        def count_recent_frequency_anomalies(self, module, series_ids, since=None, until=None):
            self.calls.append(("frequency", module, list(series_ids), since, until))
            return {"resolved-series": 5}

    repository = Repository()
    service = FrequencyService(repository)  # type: ignore[arg-type]
    response = asyncio.run(service.get_profile("conn", "resolved-series", SINCE, UNTIL))

    assert repository.calls == [
        ("absence", "conn", ["resolved-series"], SINCE, UNTIL),
        ("frequency", "conn", ["resolved-series"], SINCE, UNTIL),
    ]
    assert response.recent_absence_count == 4
    assert response.recent_frequency_anomaly_count == 5


def test_service_omits_until_keyword_for_existing_event_repository_fakes():
    class LegacyRepository:
        def __init__(self):
            self.calls = []

        def query_recent_frequency_events(self, module, series_id, since=None, limit=50):
            self.calls.append((module, series_id, since, limit))
            return []

    repository = LegacyRepository()
    service = FrequencyService(repository)  # type: ignore[arg-type]
    response = asyncio.run(service.get_events("conn", "series", SINCE, 50))

    assert repository.calls == [("conn", "series", SINCE, 51)]
    assert response.count == 0
    assert response.truncated is False


class _RouteService:
    def __init__(self):
        self.calls = []

    async def list_profiles(self, **kwargs):
        self.calls.append(("list_profiles", kwargs))
        return []

    async def get_profile(self, **kwargs):
        self.calls.append(("get_profile", kwargs))
        raise asyncio.TimeoutError

    async def get_events(self, **kwargs):
        self.calls.append(("get_events", kwargs))
        raise asyncio.TimeoutError


@pytest.fixture
def route_client():
    service = _RouteService()
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_frequency_service] = lambda: service
    app.dependency_overrides[require_operator_api_key] = lambda: None
    try:
        yield TestClient(app), service
    finally:
        app.dependency_overrides.clear()


def test_fastapi_read_routes_forward_closed_window_and_decoded_uci(route_client):
    client, service = route_client
    since_text = "2026-11-30T23:00:00+00:00"
    until_text = "2026-12-03T11:00:00+00:00"

    list_response = client.get(
        "/api/v1/frequency/profiles",
        params={"module": "conn", "uci": ["same-series", "same-series"], "since": since_text, "until": until_text},
    )
    legacy_list_response = client.get("/api/v1/frequency/profiles", params={"module": "conn"})
    profile_response = client.get(
        "/api/v1/frequency/profile",
        params={"module": "conn", "uci": "series/with/slashes", "since": since_text, "until": until_text},
    )
    event_response = client.get(
        "/api/v1/frequency/opaque/events",
        params={"module": "conn", "uci": "series/with/slashes", "since": since_text, "until": until_text, "limit": 50},
    )

    assert list_response.status_code == legacy_list_response.status_code == 200
    assert profile_response.status_code == 504
    assert event_response.status_code == 504
    assert service.calls[0] == (
        "list_profiles",
        {"module": "conn", "series_ids": ["same-series", "same-series"], "since": SINCE, "until": UNTIL},
    )
    assert service.calls[1] == ("list_profiles", {"module": "conn", "series_ids": None, "since": None})
    assert service.calls[2] == (
        "get_profile",
        {"module": "conn", "series_id": "series/with/slashes", "since": SINCE, "until": UNTIL},
    )
    assert service.calls[3] == (
        "get_events",
        {"module": "conn", "series_id": "series/with/slashes", "since": SINCE, "limit": 50, "until": UNTIL},
    )


@pytest.mark.parametrize(
    ("path", "base_params", "interval_params"),
    [
        (
            "/api/v1/frequency/profiles",
            {"module": "conn"},
            {"since": "2026-12-01T00:00:00"},
        ),
        (
            "/api/v1/frequency/profile",
            {"module": "conn", "uci": "series"},
            {"until": "2026-12-03T12:00:00"},
        ),
        (
            "/api/v1/frequency/series/events",
            {"module": "conn", "uci": "series"},
            {"since": "2026-12-03T11:00:00+00:00", "until": "2026-12-03T11:00:00+00:00"},
        ),
        (
            "/api/v1/frequency/profiles",
            {"module": "conn"},
            {"since": "2026-12-03T12:00:00+00:00", "until": "2026-12-03T11:00:00+00:00"},
        ),
    ],
)
def test_fastapi_rejects_naive_or_invalid_explicit_intervals_without_query(route_client, path, base_params, interval_params):
    client, service = route_client

    response = client.get(path, params={**base_params, **interval_params})

    assert response.status_code == 422
    assert service.calls == []


def test_fastapi_accepts_until_only_and_legacy_reads_omit_upper_bound(route_client):
    client, service = route_client
    until_only = client.get("/api/v1/frequency/profiles", params={"module": "conn", "until": "2026-12-03T11:00:00+00:00"})
    legacy = client.get("/api/v1/frequency/profiles", params={"module": "conn"})

    assert until_only.status_code == legacy.status_code == 200
    assert service.calls == [
        ("list_profiles", {"module": "conn", "series_ids": None, "since": None, "until": UNTIL}),
        ("list_profiles", {"module": "conn", "series_ids": None, "since": None}),
    ]


def test_fastapi_event_route_keeps_limit_cap_and_legacy_omission(route_client):
    client, service = route_client

    capped = client.get("/api/v1/frequency/series/events", params={"uci": "series", "limit": 200})
    rejected = client.get("/api/v1/frequency/series/events", params={"uci": "series", "limit": 201})
    legacy = client.get("/api/v1/frequency/series/events", params={"uci": "series"})

    assert capped.status_code == 504
    assert rejected.status_code == 422
    assert legacy.status_code == 504
    assert service.calls == [
        ("get_events", {"module": "conn", "series_id": "series", "since": None, "limit": 200}),
        ("get_events", {"module": "conn", "series_id": "series", "since": None, "limit": 50}),
    ]
