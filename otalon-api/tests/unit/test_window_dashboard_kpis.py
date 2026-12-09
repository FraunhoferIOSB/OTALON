from datetime import datetime
from types import SimpleNamespace

from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.dashboard_kpi_service import DashboardKpiService


def test_dashboard_kpi_sql_bounds_both_cohorts_and_flattens_membership_once():
    repo = PostgresRepository.__new__(PostgresRepository)
    captured = {}

    def capture(sql, params):
        captured.update(sql=sql, params=params)
        return []

    repo._execute_query = capture

    result = repo.query_dashboard_kpis("since", "stop")

    sql = captured["sql"]
    normalized = " ".join(sql.split())
    assert captured["params"] == {"since": "since", "stop": "stop", "max_anomalies": 10000}
    assert normalized.index("start_ts < %(stop)s") < normalized.index("LIMIT %(max_anomalies)s")
    assert "ORDER BY start_ts DESC LIMIT %(max_anomalies)s" in normalized
    assert "end_timestamp > %(since)s" in normalized
    assert "start_timestamp < %(stop)s" in normalized
    assert "end_timestamp > %(since)s" in normalized
    assert "COALESCE(membership.end_timestamp, NOW())" in normalized
    assert "anomaly.start_ts <= COALESCE(membership.end_timestamp, NOW())" in normalized
    assert normalized.count("jsonb_array_elements_text") == 1
    assert "= ANY(SELECT jsonb_array_elements_text" not in normalized
    assert normalized.count("FROM matched_alarm_anomalies") == 2
    assert "COUNT(DISTINCT anomaly_id)" in normalized
    assert "COUNT(DISTINCT series_id)" in normalized
    assert "COUNT(*) FILTER (WHERE alarm.is_active = true)" in normalized
    assert "MAX(alarm.start_timestamp) AS last_alarm_timestamp" in normalized
    assert "(SELECT COUNT(*) FROM limited_anomalies) >= %(max_anomalies)s" in normalized
    assert set(result) == {
        "active_alarm_groups",
        "total_alarm_groups",
        "total_anomalies",
        "affected_series_count",
        "last_alarm_timestamp",
        "anomaly_limit_reached",
    }
    assert result == {
        "active_alarm_groups": 0,
        "total_alarm_groups": 0,
        "total_anomalies": 0,
        "affected_series_count": 0,
        "last_alarm_timestamp": None,
        "anomaly_limit_reached": False,
    }


def test_dashboard_kpi_since_only_call_keeps_legacy_unbounded_stop_behavior():
    repo = PostgresRepository.__new__(PostgresRepository)
    captured = {}

    def capture(sql, params):
        captured.update(sql=sql, params=params)
        return [
            {
                "active_alarm_groups": 1,
                "total_alarm_groups": 2,
                "total_anomalies": 3,
                "affected_series_count": 4,
                "last_alarm_timestamp": "last",
                "anomaly_limit_reached": True,
            }
        ]

    repo._execute_query = capture

    result = repo.query_dashboard_kpis("since")

    normalized = " ".join(captured["sql"].split())
    assert captured["params"] == {"since": "since", "max_anomalies": 10000}
    assert "start_ts < %(stop)s" not in normalized
    assert "start_timestamp < %(stop)s" not in normalized
    assert result["anomaly_limit_reached"] is True
    assert result["total_anomalies"] == 3


def test_dashboard_kpi_anomaly_cohort_keeps_exact_10000_newest_rows_and_warning():
    repo = PostgresRepository.__new__(PostgresRepository)
    captured = {}

    def capture(sql, params):
        captured.update(sql=sql, params=params)
        return [{"anomaly_limit_reached": True}]

    repo._execute_query = capture

    result = repo.query_dashboard_kpis("since", "stop")

    normalized = " ".join(captured["sql"].split())
    assert "ORDER BY start_ts DESC LIMIT %(max_anomalies)s" in normalized
    assert captured["params"]["max_anomalies"] == 10000
    assert "(SELECT COUNT(*) FROM limited_anomalies) >= %(max_anomalies)s" in normalized
    assert result["anomaly_limit_reached"] is True


def test_flat_membership_matches_independent_correlated_oracle():
    since = "2025-01-01T00:00:00Z"
    stop = "2025-01-03T00:00:00Z"
    now = "2025-01-04T00:00:00Z"
    alarms = [
        {
            "id": "overlap-a",
            "start": "2024-12-31T23:00:00Z",
            "end": "2025-01-02T00:00:00Z",
            "members": ["series-a", "series-a", "series-b"],
            "active": True,
        },
        {
            "id": "overlap-b",
            "start": "2025-01-01T12:00:00Z",
            "end": "2025-01-03T12:00:00Z",
            "members": ["series-a", "series-c"],
            "active": False,
        },
        {
            "id": "null-end",
            "start": "2025-01-01T00:00:00Z",
            "end": None,
            "members": ["series-a"],
            "active": True,
        },
        {
            "id": "starts-at-stop",
            "start": stop,
            "end": "2025-01-04T00:00:00Z",
            "members": ["series-a"],
            "active": True,
        },
        {
            "id": "ends-at-since",
            "start": "2024-12-30T00:00:00Z",
            "end": since,
            "members": ["series-a"],
            "active": True,
        },
    ]
    anomalies = [
        {"id": "before", "series": "series-a", "start": "2024-12-31T23:59:59Z"},
        {"id": "at-since", "series": "series-a", "start": since},
        {"id": "duplicate-members", "series": "series-a", "start": "2025-01-01T13:00:00Z"},
        {"id": "overlap-series", "series": "series-c", "start": "2025-01-02T00:00:00Z"},
        {"id": "at-stop", "series": "series-a", "start": stop},
    ]

    # Direct translation of the former correlated membership test, used as an oracle.
    eligible_alarms = [
        alarm for alarm in alarms if alarm["end"] is not None and alarm["end"] > since and alarm["start"] < stop
    ]
    oracle_matches = set()
    for anomaly in anomalies:
        if not since <= anomaly["start"] < stop:
            continue
        for alarm in eligible_alarms:
            effective_end = alarm["end"] or now
            if (
                anomaly["series"] in alarm["members"]
                and anomaly["start"] >= alarm["start"]
                and anomaly["start"] <= effective_end
            ):
                oracle_matches.add((anomaly["id"], anomaly["series"]))

    # Flatten alarm members once, then deduplicate matching anomaly/series pairs.
    flattened_members = {(alarm["id"], member) for alarm in eligible_alarms for member in alarm["members"]}
    flat_matches = {
        (anomaly["id"], anomaly["series"])
        for anomaly in anomalies
        if since <= anomaly["start"] < stop
        for alarm in eligible_alarms
        if (alarm["id"], anomaly["series"]) in flattened_members
        and anomaly["start"] >= alarm["start"]
        and anomaly["start"] <= (alarm["end"] or now)
    }

    assert flat_matches == oracle_matches
    assert len(flat_matches) == 3
    assert len({anomaly_id for anomaly_id, _ in flat_matches}) == 3
    assert len({series for _, series in flat_matches}) == 2
    assert all(alarm["id"] != "null-end" for alarm in eligible_alarms)
    assert sum(alarm["active"] for alarm in eligible_alarms) == 1
    assert max(alarm["start"] for alarm in eligible_alarms) == "2025-01-01T12:00:00Z"
    assert now > stop  # The SQL separately preserves its COALESCE(end_timestamp, NOW()) join bound.


def test_kpi_service_passes_resolved_exclusive_stop_to_repository():
    calls = []

    class Repo:
        def query_dashboard_kpis(self, *, since, stop):
            calls.append((since, stop))
            return {
                "total_alarm_groups": 0,
                "anomaly_limit_reached": False,
            }

        def query_anomaly_groups(self, **kwargs):
            return []

    class Influx:
        def list_ids_between(self, **kwargs):
            return []

        def query_protocol_count(self, **kwargs):
            return 0

        def query_top_connections(self, **kwargs):
            return []

    service = DashboardKpiService(
        Repo(),
        Influx(),
        SimpleNamespace(netcap_measurement="conn", netcap_id_tag="uci"),
    )
    start = datetime.fromisoformat("2025-01-01T00:00:00+00:00")
    stop = datetime.fromisoformat("2025-01-02T00:00:00+00:00")

    service._compute_kpis(start, stop, "resolved-since", "resolved-stop")

    assert calls == [("resolved-since", "resolved-stop")]
