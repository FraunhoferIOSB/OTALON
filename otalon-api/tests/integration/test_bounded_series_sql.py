"""Real disposable-PostgreSQL acceptance tests for bounded series reads."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg2
import pytest
from psycopg2 import sql
from psycopg2.extras import Json

from otalon_api.domain.netcap.models import proto_series_hash
from otalon_api.domain.netcap.proto_resolver import ProtoHashResolver
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.detection_readiness_service import FEATURES, DetectionReadinessService

DISPOSABLE_DATABASE = "perf_disposable_a1"
DISPOSABLE_GATE = "OTALON_PERF_DISPOSABLE_PG"
SQL_NULL = object()
JSON_NULL = object()


class CountingPostgresRepository(PostgresRepository):
    """Count real repository query executions without replacing the executor."""

    def __init__(self) -> None:
        super().__init__(
            host="127.0.0.1",
            port=5432,
            user="postgres",
            password="",
            database=DISPOSABLE_DATABASE,
            min_connections=1,
            max_connections=2,
        )
        self.query_count = 0

    def _execute_query(self, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.query_count += 1
        return super()._execute_query(sql, params)


@pytest.fixture
def disposable_pg() -> Any:
    if os.environ.get(DISPOSABLE_GATE) != "1" or os.environ.get("OTALON_PERF_DISPOSABLE_DB") != DISPOSABLE_DATABASE:
        pytest.skip(
            "requires explicit OTALON_PERF_DISPOSABLE_PG=1 and " f"OTALON_PERF_DISPOSABLE_DB={DISPOSABLE_DATABASE}"
        )

    connection = psycopg2.connect(
        host="127.0.0.1",
        port=5432,
        user="postgres",
        password="",
        dbname=DISPOSABLE_DATABASE,
        connect_timeout=5,
    )
    repository: CountingPostgresRepository | None = None
    schema = f"perf_bounded_{uuid.uuid4().hex}"
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), inet_server_addr()::text, " "host(inet_server_addr())")
            database, server_address, server_host = cursor.fetchone()
            assert database == DISPOSABLE_DATABASE
            assert server_address is not None
            assert server_address in {"127.0.0.1", "127.0.0.1/32"}
            assert server_host == "127.0.0.1"
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            cursor.execute("SET statement_timeout = '30s'")
            cursor.execute(
                "CREATE TABLE bounds ("
                "module varchar NOT NULL, series_id varchar NOT NULL, "
                "lower_bounds json, upper_bounds json, trained_at timestamptz, "
                "PRIMARY KEY (module, series_id))"
            )
            cursor.execute(
                "CREATE TABLE anomalies ("
                "id varchar PRIMARY KEY, module varchar, series_id varchar, "
                "anomaly_type varchar, start_ts timestamptz, end_ts timestamptz, "
                "violated_features json, violated_feature_details json)"
            )
        connection.commit()

        repository = CountingPostgresRepository()
        repository._dsn["options"] = f"-c search_path={schema} -c statement_timeout=30000"
        yield {
            "connection": connection,
            "repository": repository,
            "service": DetectionReadinessService(repository, "/missing/config.json", "/missing/models"),
            "schema": schema,
        }
    finally:
        if repository is not None:
            if repository._pool is not None:
                repository._pool.closeall()
        connection.close()


def _insert_bound(
    connection: Any,
    module: str,
    series_id: str,
    lower: dict[str, Any] | None,
    upper: dict[str, Any] | None,
    trained_at: datetime | None,
) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO bounds "
            "(module, series_id, lower_bounds, upper_bounds, trained_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (
                module,
                series_id,
                Json(lower) if lower is not None else None,
                Json(upper) if upper is not None else None,
                trained_at,
            ),
        )
    connection.commit()


def _insert_anomaly(
    connection: Any,
    anomaly_id: str,
    module: str,
    series_id: str,
    anomaly_type: str,
    start_ts: datetime | None,
    end_ts: datetime | None = None,
    features: Any = SQL_NULL,
    details: Any = SQL_NULL,
) -> None:
    def adapt_json(value: Any) -> Any:
        if value is SQL_NULL:
            return None
        return Json(None if value is JSON_NULL else value)

    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO anomalies "
            "(id, module, series_id, anomaly_type, start_ts, end_ts, "
            "violated_features, violated_feature_details) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                anomaly_id,
                module,
                series_id,
                anomaly_type,
                start_ts,
                end_ts,
                adapt_json(features),
                adapt_json(details),
            ),
        )
    connection.commit()


def _at(day: int = 1, microsecond: int = 0) -> datetime:
    return datetime(2024, 1, day, 12, 0, 0, microsecond, tzinfo=timezone.utc)


def _reset_query_count(repository: CountingPostgresRepository) -> None:
    repository.query_count = 0


def _timestamp(value: Any) -> Any:
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return value


def _shared_projection(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "module": row["module"],
        "series_id": row["series_id"],
        "state": row["state"],
        "has_bounds": row["has_bounds"],
        "violation_count": row["violation_count"],
        "nobounds_count": row["nobounds_count"],
        "ok": row["ok"],
        "last_trained_at": _timestamp(row.get("last_trained_at")),
        "latest_event_ts": _timestamp(row.get("latest_event_ts")),
        "latest_event_type": row.get("latest_event_type"),
        "affected_features": sorted(row.get("affected_features") or []),
    }


def _assert_page_matches_legacy(
    service: DetectionReadinessService,
    page: dict[str, Any],
    *,
    module: str,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[dict[str, Any]]:
    legacy = service.bounds(module=module, state=None, since=since, query=None, until=until)
    bounded = sorted(page["items"], key=lambda row: (row["module"], row["series_id"]))
    legacy = sorted(legacy, key=lambda row: (row["module"], row["series_id"]))
    assert [_shared_projection(row) for row in bounded] == [_shared_projection(row) for row in legacy]
    return legacy


@pytest.mark.parametrize(
    ("case", "canonical", "alias", "expected"),
    [
        ("canonical-only", ["series-c"], [], ["series-c"]),
        ("alias-only", [], ["series-a"], ["series-a"]),
        ("both-populated", ["series-c"], ["series-a"], ["series-c"]),
        ("canonical-other-key-alias-query-key", ["series-c"], [], ["series-c"]),
    ],
)
def test_fleet_alias_selection_and_legacy_projection(
    disposable_pg: Any,
    case: str,
    canonical: list[str],
    alias: list[str],
    expected: list[str],
) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    service = disposable_pg["service"]
    for series_id in canonical:
        _insert_bound(connection, "conn", series_id, {"lo": 1}, {"hi": 9}, _at())
        _insert_anomaly(
            connection,
            f"{case}-violation-{series_id}",
            "conn",
            series_id,
            "BoundViolation",
            _at(2),
            features=["octets"],
        )
        _insert_anomaly(
            connection,
            f"{case}-ignored-type-{series_id}",
            "conn",
            series_id,
            "OtherType",
            _at(3),
        )
    for series_id in alias:
        _insert_bound(connection, "netcap", series_id, {"lo": 2}, {"hi": 8}, _at())
        _insert_anomaly(
            connection,
            f"{case}-alias-violation-{series_id}",
            "netcap",
            series_id,
            "BoundViolation",
            _at(2),
            features=["packets"],
        )
        _insert_anomaly(
            connection,
            f"{case}-alias-unbounded-{series_id}",
            "netcap",
            series_id,
            "OtherType",
            _at(3),
        )
    if case == "canonical-other-key-alias-query-key":
        _insert_anomaly(
            connection,
            f"{case}-alias-only-no-bounds",
            "netcap",
            "alias-no-bound-key",
            "OtherType",
            _at(2),
        )
    if case == "alias-only":
        _insert_anomaly(
            connection,
            f"{case}-canonical-other-type-{alias[0]}",
            "conn",
            alias[0],
            "OtherType",
            _at(3),
        )
    if case == "both-populated":
        _insert_anomaly(
            connection,
            f"{case}-alias-same-key-{canonical[0]}",
            "netcap",
            canonical[0],
            "BoundViolation",
            _at(4),
            features=["packets"],
        )

    start, stop = _at(), _at(5)
    page = service.bounded_series_page(
        module="conn",
        states=None,
        since=start,
        until=stop,
        query=None,
        sort="series_id",
        direction="asc",
        limit=20,
        offset=0,
    )
    assert [row["series_id"] for row in page["items"]] == expected
    assert "alias-no-bound-key" not in {row["series_id"] for row in page["items"]}
    if case == "alias-only":
        assert page["items"][0]["state"] == "OK"
        assert page["items"][0]["violation_count"] == 0
    if case == "both-populated":
        assert page["items"][0]["violation_count"] == 1
    legacy = _assert_page_matches_legacy(service, page, module="conn", since=start, until=stop)
    assert len(legacy) == len(expected)
    if case == "canonical-other-key-alias-query-key":
        # Fleet selection chooses conn before exact filtering. The legacy exact
        # query falls back to netcap for this missing conn key; bounded detail
        # deliberately does not make that different per-key fallback choice.
        _insert_bound(connection, "netcap", "series-a", {"lo": 2}, {"hi": 8}, _at())
        _insert_anomaly(
            connection,
            "canonical-distinction-netcap-violation",
            "netcap",
            "series-a",
            "BoundViolation",
            _at(2),
            features=["packets"],
        )
        assert repository.query_bounds("conn", "series-a")[0]["module"] == "netcap"
        assert service.bounded_series_detail(module="conn", series_id="series-a", since=None, until=None) is None


def test_alias_query_key_is_not_rescued_by_other_alias_population(
    disposable_pg: Any,
) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    _insert_bound(connection, "conn", "canonical-key", {}, {}, _at())
    _insert_bound(connection, "netcap", "legacy-only-key", {}, {}, _at())
    _insert_anomaly(
        connection,
        "alias-selected-no-bounds",
        "conn",
        "alias-selected-no-bounds",
        "OtherType",
        _at(2),
    )
    result = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert {row["series_id"] for row in result["items"]} == {
        "canonical-key",
        "alias-selected-no-bounds",
    }
    assert result["total"] == 2


def test_empty_filtered_page_keeps_canonical_fleet_alias_choice(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    _insert_bound(connection, "conn", "canonical-present", {}, {}, _at())
    _insert_bound(connection, "netcap", "alias-target", {}, {}, _at())
    page = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query="alias-target",
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert page["total"] == 0
    assert page["items"] == []
    assert service.bounds("conn", None, None, "alias-target") == []


def test_trained_no_events_and_no_bounds_all_anomaly_types(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    features = list(FEATURES["conn"])
    _insert_bound(connection, "conn", "trained-clear", {"x": 1}, {"x": 4}, _at())
    _insert_bound(connection, "conn", "trained-event", {"x": 1}, {"x": 4}, _at())
    _insert_anomaly(
        connection,
        "trained-event-bound-violation",
        "conn",
        "trained-event",
        "BoundViolation",
        _at(2),
        features=["octets"],
    )
    _insert_anomaly(
        connection,
        "trained-event-other-type",
        "conn",
        "trained-event",
        "OtherType",
        _at(3),
        features=["packets"],
    )
    _insert_anomaly(
        connection,
        "unbounded-violation",
        "conn",
        "unbounded",
        "BoundViolation",
        _at(2),
    )
    _insert_anomaly(
        connection,
        "unbounded-other-type",
        "conn",
        "unbounded",
        "OtherType",
        _at(3),
    )
    _insert_anomaly(
        connection,
        "canonical-bound-suppresses-no-bounds",
        "conn",
        "trained-clear",
        "OtherType",
        _at(4),
    )
    _insert_bound(connection, "netcap", "alias-suppressed-by-canonical", {}, {}, _at())
    _insert_anomaly(
        connection,
        "alias-anomaly-does-not-join-canonical-population",
        "netcap",
        "alias-suppressed-by-canonical",
        "OtherType",
        _at(2),
    )
    _insert_anomaly(
        connection,
        "alias-nobounds-not-canonical",
        "netcap",
        "alias-no-bound-key",
        "OtherType",
        _at(2),
    )
    page = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert page["total"] == 3
    rows = {row["series_id"]: row for row in page["items"]}
    assert len(rows) == len(page["items"]) == 3
    assert rows["trained-clear"]["state"] == "OK"
    assert rows["trained-clear"]["violation_count"] == 0
    assert rows["trained-event"]["state"] == "BoundViolation"
    assert rows["trained-event"]["violation_count"] == 1
    assert rows["unbounded"]["state"] == "NoBounds"
    assert rows["unbounded"]["violation_count"] == 2
    assert rows["unbounded"]["nobounds_count"] == 2
    assert rows["unbounded"]["affected_features"] == sorted(features)
    assert "alias-no-bound-key" not in rows
    assert "alias-suppressed-by-canonical" not in rows
    _assert_page_matches_legacy(service, page, module="conn")
    detail = service.bounded_series_detail(module="conn", series_id="unbounded", since=None, until=None)
    assert detail is not None
    assert detail["item"]["state"] == "NoBounds"
    assert detail["feature_event_counts"] == {feature: 2 for feature in features}


def test_page_summary_groups_order_empty_offsets_and_legacy_fields(
    disposable_pg: Any,
) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    repo = disposable_pg["repository"]
    _insert_bound(connection, "conn", "conn-ok", {}, {}, _at())
    _insert_bound(connection, "conn", "conn-untimed", {}, {}, None)
    _insert_bound(connection, "conn", "shared-key", {}, {}, _at())
    _insert_bound(connection, "mac_traffic", "mac-ok", {}, {}, _at(2))
    _insert_bound(connection, "mac_traffic", "shared-key", {}, {}, _at())
    _insert_anomaly(
        connection,
        "conn-event",
        "conn",
        "conn-ok",
        "BoundViolation",
        _at(3),
        features=["octets"],
    )
    _insert_anomaly(
        connection,
        "mac-unbounded",
        "mac_traffic",
        "mac-unbounded",
        "OtherType",
        _at(4),
    )

    page = service.bounded_series_page(
        module=None,
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert page["total"] == 6 == len(page["items"])
    assert [(row["module"], row["series_id"]) for row in page["items"]] == [
        ("conn", "conn-ok"),
        ("conn", "conn-untimed"),
        ("mac_traffic", "mac-ok"),
        ("mac_traffic", "mac-unbounded"),
        ("conn", "shared-key"),
        ("mac_traffic", "shared-key"),
    ]
    compact = page["items"][0]
    assert not {
        "current_bounds",
        "timeline",
        "timeline_events",
        "available_features",
    }.intersection(compact)
    filtered = service.bounded_series_page(
        module=None,
        states=["OK"],
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert filtered["total"] == 4
    summary = service.bounded_series_page(
        module=None,
        states=["OK"],
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=1,
        offset=0,
        view="summary",
    )
    assert summary == {
        "total": 6,
        "state_counts": {"NoBounds": 1, "BoundViolation": 1, "OK": 4},
        "event_count": 2,
        "nobounds_count": 1,
    }
    groups = service.bounded_series_page(
        module=None,
        states=None,
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=10,
        offset=0,
        view="groups",
    )
    assert groups["total"] == len(groups["items"]) == 4
    assert [(item["module"], item["state"]) for item in groups["items"]] == [
        ("mac_traffic", "NoBounds"),
        ("mac_traffic", "OK"),
        ("conn", "BoundViolation"),
        ("conn", "OK"),
    ]
    grouped = {(item["module"], item["state"]): item for item in groups["items"]}
    assert {
        key: (value["series_count"], value["event_count"], value["nobounds_count"]) for key, value in grouped.items()
    } == {
        ("mac_traffic", "NoBounds"): (1, 1, 1),
        ("mac_traffic", "OK"): (2, 0, 0),
        ("conn", "BoundViolation"): (1, 1, 0),
        ("conn", "OK"): (2, 0, 0),
    }
    assert _timestamp(grouped[("mac_traffic", "NoBounds")]["latest_event_ts"]) == _at(4)
    assert grouped[("mac_traffic", "OK")]["latest_event_ts"] is None
    latest_order = service.bounded_series_page(
        module=None,
        states=None,
        since=None,
        until=None,
        query=None,
        sort="latest_event_ts",
        direction="desc",
        limit=10,
        offset=0,
    )
    assert latest_order["items"][-1]["latest_event_ts"] is None
    assert [(row["module"], row["series_id"]) for row in latest_order["items"] if row["latest_event_ts"] is None] == [
        ("conn", "conn-untimed"),
        ("conn", "shared-key"),
        ("mac_traffic", "mac-ok"),
        ("mac_traffic", "shared-key"),
    ]
    empty = service.bounded_series_page(
        module=None,
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=50,
    )
    assert empty["total"] == 6
    assert empty["items"] == []
    assert empty["has_more"] is False
    legacy = service.bounds(None, None, None, None)
    assert [_shared_projection(row) for row in sorted(legacy, key=lambda r: (r["module"], r["series_id"]))] == [
        _shared_projection(row) for row in sorted(page["items"], key=lambda r: (r["module"], r["series_id"]))
    ]
    _reset_query_count(repo)
    service.bounded_series_page(
        module=None,
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=10,
        offset=0,
    )
    assert repo.query_count == 1


def test_feature_precedence_and_full_window_feature_counts(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    cases = [
        ("empty-over-details", [], {"ignored": 1}, []),
        ("array-normalized", ["zeta", "", "alpha", "zeta"], {"ignored": 1}, ["alpha", "zeta"]),
        ("comma-string", " beta,alpha, beta, ", {"ignored": 1}, ["alpha", "beta"]),
        ("details-fallback", SQL_NULL, {"gamma": 1, "delta": 2}, ["delta", "gamma"]),
        ("missing-details", SQL_NULL, SQL_NULL, []),
        ("null-feature-json", JSON_NULL, {"epsilon": 1}, ["epsilon"]),
        ("null-details-json", SQL_NULL, JSON_NULL, []),
    ]
    for index, (series_id, raw, details, expected) in enumerate(cases):
        _insert_bound(connection, "conn", series_id, {"lower": index}, {"upper": index + 1}, _at())
        _insert_anomaly(
            connection,
            f"feature-event-{index}",
            "conn",
            series_id,
            "BoundViolation",
            _at(2),
            features=raw,
            details=details,
        )
    # A second in-window event contributes to gamma's full-window count, even
    # though the test below uses the same event window for both endpoints.
    _insert_anomaly(
        connection,
        "details-fallback-second",
        "conn",
        "details-fallback",
        "BoundViolation",
        _at(3),
        details={"gamma": 1},
    )
    _insert_anomaly(
        connection,
        "feature-event-outside-window",
        "conn",
        "details-fallback",
        "BoundViolation",
        _at(6),
        details={"gamma": 1},
    )

    start, stop = _at(), _at(5)
    for index, (series_id, raw, details, expected) in enumerate(cases):
        legacy_row = next(
            row for row in service.bounds("conn", None, start, None, stop) if row["series_id"] == series_id
        )
        raw_value = None if raw in (SQL_NULL, JSON_NULL) else raw
        details_value = None if details in (SQL_NULL, JSON_NULL) else details
        oracle = DetectionReadinessService._violated_features(
            {
                "violated_features": raw_value,
                "violated_feature_details": details_value,
            }
        )
        assert oracle == expected
        timeline_features = sorted(
            {feature for event in legacy_row["timeline_events"] for feature in event["features"]}
        )
        assert timeline_features == sorted(expected)
        detail = service.bounded_series_detail(module="conn", series_id=series_id, since=start, until=stop)
        assert detail is not None
        assert detail["current_bounds"] == {
            "lower_bounds": {"lower": index},
            "upper_bounds": {"upper": index + 1},
        }
        assert detail["item"]["affected_features"] == sorted(expected)
        expected_counts = {feature: 0 for feature in set(FEATURES["conn"]).union(expected)}
        for feature in expected:
            expected_counts[feature] = 1
        if series_id == "details-fallback":
            expected_counts["gamma"] = 2
        assert detail["feature_event_counts"] == expected_counts
        bounded_events = service.bounded_series_events(
            module="conn", series_id=series_id, since=start, until=stop, limit=10, offset=0
        )
        assert bounded_events is not None
        assert sorted((_timestamp(item["ts"]), sorted(item["features"])) for item in bounded_events["items"]) == sorted(
            (event["ts"], sorted(event["features"])) for event in legacy_row["timeline_events"]
        )


def test_half_open_aware_subsecond_and_null_timestamp_behavior(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    start = datetime(2024, 2, 1, 0, 0, 0, 100001, tzinfo=timezone.utc)
    stop = datetime(2024, 2, 1, 0, 0, 1, 0, tzinfo=timezone.utc)
    _insert_bound(connection, "conn", "windowed", {}, {}, _at())
    timestamps = [
        start.replace(microsecond=100000),
        start,
        start.replace(microsecond=500000),
        stop,
        stop.replace(microsecond=1),
    ]
    for index, timestamp in enumerate(timestamps):
        _insert_anomaly(
            connection,
            f"window-event-{index}",
            "conn",
            "windowed",
            "BoundViolation",
            timestamp,
            features=[f"f{index}"],
        )
    _insert_anomaly(
        connection,
        "window-null-start-bound",
        "conn",
        "windowed",
        "BoundViolation",
        None,
        features=["null-start-feature"],
    )
    _insert_anomaly(
        connection,
        "window-null-start-unbounded",
        "conn",
        "unbounded-null",
        "OtherType",
        None,
    )
    detail = service.bounded_series_detail(module="conn", series_id="windowed", since=start, until=stop)
    assert detail is not None
    assert detail["item"]["violation_count"] == 2
    assert _timestamp(detail["item"]["latest_event_ts"]) == start.replace(microsecond=500000)
    events = service.bounded_series_events(
        module="conn", series_id="windowed", since=start, until=stop, limit=20, offset=0
    )
    assert events is not None
    assert events["total"] == 2
    assert {_timestamp(item["ts"]) for item in events["items"]} == {
        start,
        start.replace(microsecond=500000),
    }
    all_time = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query="windowed",
        sort="series_id",
        direction="asc",
        limit=5,
        offset=0,
    )
    row = all_time["items"][0]
    assert row["violation_count"] == 6
    assert _timestamp(row["latest_event_ts"]) == stop.replace(microsecond=1)
    assert "null-start-feature" not in row["affected_features"]
    all_time_detail = service.bounded_series_detail(module="conn", series_id="windowed", since=None, until=None)
    assert all_time_detail is not None
    assert all_time_detail["item"]["violation_count"] == 6
    assert all_time_detail["feature_event_counts"]["f0"] == 1
    assert all_time_detail["feature_event_counts"]["f4"] == 1
    assert all_time_detail["feature_event_counts"].get("null-start-feature", 0) == 0
    all_time_events = service.bounded_series_events(
        module="conn", series_id="windowed", since=None, until=None, limit=10, offset=0
    )
    assert all_time_events is not None
    assert all_time_events["total"] == 5
    legacy_row = next(row for row in service.bounds("conn", None, None, "windowed") if row["series_id"] == "windowed")
    assert len(legacy_row["timeline_events"]) == 5
    assert legacy_row["latest_event_ts"] == stop.replace(microsecond=1)
    assert "null-start-feature" not in legacy_row["affected_features"]
    assert not any(row["series_id"] == "unbounded-null" for row in service.bounds("conn", None, None, None))
    no_bounds = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query="unbounded-null",
        sort="series_id",
        direction="asc",
        limit=5,
        offset=0,
    )
    assert no_bounds["total"] == 0


class SyntheticProtocolResolver(ProtoHashResolver):
    def __init__(self, label: str, protocol_hashes: list[str]) -> None:
        self.label = label
        self.protocol_hashes = protocol_hashes

    def matching_hashes(self, needle: str) -> list[str]:
        return self.protocol_hashes if needle.lower() in self.label else []

    def resolve_many(self, hash_values: list[str]) -> list[str]:
        return [self.label if identifier in self.protocol_hashes else identifier for identifier in hash_values]


def test_literal_global_search_and_protocol_label_before_pagination(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    literal_ids = ["literal-%-target", "literal-_-target", "literal-\\-target"]
    near_misses = ["literal-X-target", "literal-a-target", "literal-x-target"]
    for series_id in literal_ids + near_misses:
        _insert_bound(connection, "conn", series_id, {}, {}, _at())
    for query, expected in zip(["%", "_", "\\"], literal_ids):
        page = service.bounded_series_page(
            module="conn",
            states=None,
            since=None,
            until=None,
            query=query,
            sort="series_id",
            direction="asc",
            limit=1,
            offset=0,
        )
        assert page["total"] == 1
        assert [row["series_id"] for row in page["items"]] == [expected]
        empty_offset = service.bounded_series_page(
            module="conn",
            states=None,
            since=None,
            until=None,
            query=query,
            sort="series_id",
            direction="asc",
            limit=1,
            offset=1,
        )
        assert empty_offset["total"] == 1
        assert empty_offset["items"] == []

    protocol_hash, second_protocol_hash = sorted(
        [
            proto_series_hash("synthetic-protocol-a"),
            proto_series_hash("synthetic-protocol-b"),
        ]
    )
    label = "synthetic protocol label"
    _insert_bound(connection, "proto_traffic", protocol_hash, {}, {}, _at())
    _insert_bound(connection, "proto_traffic", second_protocol_hash, {}, {}, _at())
    _insert_bound(
        connection,
        "proto_traffic",
        proto_series_hash("unmatched-synthetic-protocol"),
        {},
        {},
        _at(),
    )
    service._proto_resolver = SyntheticProtocolResolver(label, [protocol_hash, second_protocol_hash])
    labelled = service.bounded_series_page(
        module="proto_traffic",
        states=None,
        since=None,
        until=None,
        query=label,
        sort="series_id",
        direction="asc",
        limit=1,
        offset=0,
    )
    assert labelled["total"] == 2
    assert labelled["items"][0]["series_id"] == protocol_hash
    assert labelled["items"][0]["series_display"] == label
    label_offset = service.bounded_series_page(
        module="proto_traffic",
        states=None,
        since=None,
        until=None,
        query=label,
        sort="series_id",
        direction="asc",
        limit=1,
        offset=1,
    )
    assert label_offset["total"] == 2
    assert label_offset["items"][0]["series_id"] == second_protocol_hash
    assert label_offset["items"][0]["series_display"] == label
    raw_hash = service.bounded_series_page(
        module="proto_traffic",
        states=None,
        since=None,
        until=None,
        query=protocol_hash,
        sort="series_id",
        direction="asc",
        limit=1,
        offset=0,
    )
    assert raw_hash["total"] == 1
    assert raw_hash["items"][0]["series_id"] == protocol_hash


def test_detail_events_exact_ids_and_large_event_offset(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    repository = disposable_pg["repository"]
    _insert_bound(connection, "conn", "known/slash-id", {"min": 1}, {"max": 8}, _at())
    assert service.bounded_series_detail(module="conn", series_id="unknown-id", since=None, until=None) is None
    assert (
        service.bounded_series_events(module="conn", series_id="unknown-id", since=None, until=None, limit=10, offset=0)
        is None
    )
    assert (
        repository.query_bounded_series_detail(
            module="conn",
            series_id="unknown-id",
            window_from=None,
            window_to=None,
            feature_map={name: list(values) for name, values in FEATURES.items()},
        )
        is None
    )
    assert (
        repository.query_bounded_series_events(
            module="conn",
            series_id="unknown-id",
            window_from=None,
            window_to=None,
            feature_map={name: list(values) for name, values in FEATURES.items()},
            limit=10,
            offset=0,
        )
        is None
    )
    detail = service.bounded_series_detail(module="conn", series_id="known/slash-id", since=None, until=None)
    assert detail is not None
    assert detail["current_bounds"] == {
        "lower_bounds": {"min": 1},
        "upper_bounds": {"max": 8},
    }
    assert "timeline" not in detail["item"]
    assert "available_features" in detail
    assert set(detail["feature_event_counts"]) == set(FEATURES["conn"])
    assert not any(detail["feature_event_counts"].values())

    base = datetime(2024, 3, 1, tzinfo=timezone.utc)
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO anomalies "
            "(id, module, series_id, anomaly_type, start_ts, end_ts, "
            "violated_features, violated_feature_details) "
            "SELECT 'generated-' || lpad(n::text, 4, '0'), 'conn', 'known/slash-id', "
            "'BoundViolation', %s::timestamptz + n * interval '1 second', NULL, '[\"octets\"]'::json, NULL "
            "FROM generate_series(0, 1198) AS generated(n)",
            (base,),
        )
    connection.commit()
    _insert_anomaly(
        connection,
        "tie-a",
        "conn",
        "known/slash-id",
        "BoundViolation",
        base + timedelta(seconds=1200),
        features=["octets"],
    )
    _insert_anomaly(
        connection,
        "tie-z",
        "conn",
        "known/slash-id",
        "BoundViolation",
        base + timedelta(seconds=1200),
        features=["octets"],
    )
    _reset_query_count(repository)
    final_page = service.bounded_series_events(
        module="conn",
        series_id="known/slash-id",
        since=None,
        until=None,
        limit=100,
        offset=1200,
    )
    assert final_page is not None
    assert final_page["total"] == 1201
    assert len(final_page["items"]) == 1
    assert final_page["items"][0]["event_id"] == "generated-0000"
    assert repository.query_count == 1
    tie_page = service.bounded_series_events(
        module="conn",
        series_id="known/slash-id",
        since=None,
        until=None,
        limit=2,
        offset=0,
    )
    assert [item["event_id"] for item in tie_page["items"]] == [
        "tie-a",
        "tie-z",
    ]

    legacy = next(
        row for row in service.bounds("conn", None, None, "known/slash-id") if row["series_id"] == "known/slash-id"
    )
    all_event_items: list[dict[str, Any]] = []
    for event_offset in (0, 500, 1000):
        all_events = service.bounded_series_events(
            module="conn",
            series_id="known/slash-id",
            since=None,
            until=None,
            limit=500,
            offset=event_offset,
        )
        assert all_events is not None
        assert all_events["total"] == 1201
        all_event_items.extend(all_events["items"])
    assert len(all_event_items) == 1201
    full_detail = service.bounded_series_detail(module="conn", series_id="known/slash-id", since=None, until=None)
    assert full_detail is not None
    assert full_detail["feature_event_counts"]["octets"] == 1201
    legacy_projection = sorted(
        (event["ts"], event["type"], sorted(event["features"])) for event in legacy["timeline_events"]
    )
    legacy_projection.sort(key=lambda event: event[0], reverse=True)
    bounded_projection = [
        (_timestamp(event["ts"]), event["type"], sorted(event["features"])) for event in all_event_items
    ]
    assert legacy_projection == bounded_projection


def test_no_bounds_events_and_trained_empty_event_page(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    service = disposable_pg["service"]
    _insert_bound(connection, "conn", "clear-series", {}, {}, _at())
    _insert_anomaly(
        connection,
        "no-bounds-other-event",
        "conn",
        "no-bounds-series",
        "OtherType",
        _at(2),
    )
    _insert_anomaly(
        connection,
        "no-bounds-violation-event",
        "conn",
        "no-bounds-series",
        "BoundViolation",
        _at(3),
    )
    no_bounds = service.bounded_series_events(
        module="conn",
        series_id="no-bounds-series",
        since=None,
        until=None,
        limit=10,
        offset=0,
    )
    assert no_bounds is not None
    assert no_bounds["total"] == 2
    assert [
        (item["event_id"], _timestamp(item["ts"]), item["type"], item["features"]) for item in no_bounds["items"]
    ] == [
        ("no-bounds-violation-event", _at(3), "NoBounds", list(FEATURES["conn"])),
        ("no-bounds-other-event", _at(2), "NoBounds", list(FEATURES["conn"])),
    ]
    clear = service.bounded_series_events(
        module="conn",
        series_id="clear-series",
        since=None,
        until=None,
        limit=10,
        offset=0,
    )
    assert clear is not None
    assert clear["total"] == 0
    assert clear["items"] == []


def test_real_hundred_thousand_row_population_remains_paged(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    service = disposable_pg["service"]
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO bounds "
            "(module, series_id, lower_bounds, upper_bounds, trained_at) "
            "SELECT 'conn', 'bulk-' || n::text, '{}'::json, '{}'::json, NULL "
            "FROM generate_series(1, 100000) AS generated(n)"
        )
        cursor.execute("SELECT COUNT(*) FROM bounds WHERE module = 'conn'")
        assert cursor.fetchone()[0] == 100000
    connection.commit()

    _reset_query_count(repository)
    page = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=50,
        offset=0,
    )
    assert page["total"] == 100000
    assert len(page["items"]) == 50
    assert repository.query_count == 1
    assert all(
        not {"current_bounds", "timeline", "timeline_events", "available_features"}.intersection(row)
        for row in page["items"]
    )

    last = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query="bulk-100000",
        sort="series_id",
        direction="asc",
        limit=50,
        offset=0,
    )
    assert last["total"] == 1
    assert [row["series_id"] for row in last["items"]] == ["bulk-100000"]
    last_empty = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query="bulk-100000",
        sort="series_id",
        direction="asc",
        limit=50,
        offset=1,
    )
    assert last_empty["total"] == 1
    assert last_empty["items"] == []
    high_offset = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="series_id",
        direction="asc",
        limit=50,
        offset=100000,
    )
    assert high_offset["total"] == 100000
    assert high_offset["items"] == []
