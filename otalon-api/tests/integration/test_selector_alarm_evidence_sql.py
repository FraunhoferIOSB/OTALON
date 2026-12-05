"""Selected-alarm evidence SQL against an explicitly gated disposable PostgreSQL DB.

Synthetic values only. Requires OTALON_PERF_DISPOSABLE_PG=1 and
OTALON_PERF_DISPOSABLE_DB=perf_disposable_a1 (localhost); no live fallback. The
fixture creates a uniquely named schema, never drops/truncates/deletes, and ends
rolled back / closed; the parent removes the whole disposable container.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg2
import pytest
from psycopg2 import sql
from psycopg2.extras import Json

from otalon_api.repositories.postgres_repo import PostgresRepository

DISPOSABLE_DATABASE = "perf_disposable_a1"
DISPOSABLE_GATE = "OTALON_PERF_DISPOSABLE_PG"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
FEATURES = {"conn": ["packet_count", "total_volume"], "mac_traffic": ["out_conn_count"], "proto_traffic": ["p"]}

SID = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/1000/80/Ethernet:IP:TCP"
SIBLING = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/2000/80/Ethernet:IP:TCP"
LITERAL = "lit%_eral'\"x"


@pytest.fixture
def evidence_pg() -> Iterator[dict[str, Any]]:
    if os.environ.get(DISPOSABLE_GATE) != "1" or os.environ.get("OTALON_PERF_DISPOSABLE_DB") != DISPOSABLE_DATABASE:
        pytest.fail(
            "requires OTALON_PERF_DISPOSABLE_PG=1 and "
            f"OTALON_PERF_DISPOSABLE_DB={DISPOSABLE_DATABASE}; no live DB fallback is permitted"
        )
    connection = psycopg2.connect(
        host="127.0.0.1", port=5432, user="postgres", password="", dbname=DISPOSABLE_DATABASE, connect_timeout=5
    )
    repository: PostgresRepository | None = None
    schema = f"perf_evidence_{uuid.uuid4().hex}"
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), host(inet_server_addr())")
            database, server_host = cursor.fetchone()
            assert database == DISPOSABLE_DATABASE
            assert server_host == "127.0.0.1"
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            cursor.execute(
                "CREATE TABLE bounds (module varchar NOT NULL, series_id varchar NOT NULL, "
                "lower_bounds json, upper_bounds json, trained_at timestamptz, "
                "first_ts timestamptz, last_ts timestamptz)"
            )
            cursor.execute(
                "CREATE TABLE anomalies (id varchar PRIMARY KEY, module varchar NOT NULL, series_id varchar NOT NULL, "
                "anomaly_type varchar NOT NULL, start_ts timestamptz, end_ts timestamptz, "
                "violated_features json, violated_feature_details json, is_anomaly boolean, alarm_id varchar)"
            )
        connection.commit()
        repository = PostgresRepository(
            host="127.0.0.1",
            port=5432,
            user="postgres",
            password="",
            database=DISPOSABLE_DATABASE,
            min_connections=1,
            max_connections=2,
        )
        repository._dsn["options"] = f"-c search_path={schema} -c statement_timeout=30000"
        yield {"connection": connection, "repository": repository}
    finally:
        connection.rollback()
        if repository is not None and repository._pool is not None:
            repository._pool.closeall()
        connection.close()


def _bound(connection: Any, module: str, series_id: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO bounds VALUES (%s, %s, '{}'::json, '{}'::json, %s, NULL, NULL)", (module, series_id, BASE)
        )
    connection.commit()


def _anomaly(
    connection: Any,
    module: str,
    series_id: str,
    kind: str,
    start: datetime,
    end: datetime | None = None,
    features: Any = None,
    details: Any = None,
) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO anomalies VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, NULL)",
            (
                uuid.uuid4().hex,
                module,
                series_id,
                kind,
                start,
                end if end is not None else start,
                None if features is None else Json(features),
                None if details is None else Json(details),
            ),
        )
    connection.commit()


def _review(repo: Any, module: str, sid: str, start: datetime, stop: datetime) -> dict[str, Any] | None:
    return repo.query_selector_review_evidence(
        module=module, series_id=sid, window_from=start, window_to=stop, feature_map=FEATURES
    )


def _present_review(repo: Any, module: str, sid: str, start: datetime, stop: datetime) -> dict[str, Any]:
    row = _review(repo, module, sid, start, stop)
    assert row is not None
    return row


def test_review_features_array_string_details_and_compact_columns(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    _bound(c, "mac_traffic", "m1")
    _anomaly(c, "mac_traffic", "m1", "BoundViolation", BASE + timedelta(minutes=1), features=["b", "a", 3, None, ""])
    _anomaly(c, "mac_traffic", "m1", "BoundViolation", BASE + timedelta(minutes=2), features="c, d ,")
    _anomaly(
        c, "mac_traffic", "m1", "BoundViolation", BASE + timedelta(minutes=3), features={}, details={"e": {"v": 1}}
    )
    row = _review(repo, "mac_traffic", "m1", BASE, BASE + timedelta(hours=1))
    assert row is not None
    assert set(row) == {"features", "state", "has_bounds", "nobounds_count"}
    assert row["features"] == ["3", "a", "b", "c", "d", "e"]
    assert (row["state"], row["has_bounds"], row["nobounds_count"]) == ("BoundViolation", True, 0)


def test_review_window_is_strict_half_open_and_missing_is_none(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    _bound(c, "mac_traffic", "m1")
    point = BASE + timedelta(minutes=5)
    _anomaly(c, "mac_traffic", "m1", "BoundViolation", point, features=["f"])
    assert _present_review(repo, "mac_traffic", "m1", BASE, point)["features"] == []  # to is exclusive
    assert _present_review(repo, "mac_traffic", "m1", point, point + timedelta(milliseconds=1))["features"] == ["f"]
    assert (
        _present_review(repo, "mac_traffic", "m1", point + timedelta(milliseconds=1), point + timedelta(hours=1))[
            "features"
        ]
        == []
    )
    assert _review(repo, "mac_traffic", "absent", BASE, BASE + timedelta(hours=1)) is None


def test_review_nobounds_projection_uses_feature_map(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    _anomaly(c, "mac_traffic", "nb", "NoBounds", BASE + timedelta(minutes=1))
    _anomaly(c, "mac_traffic", "nb", "NoBounds", BASE + timedelta(minutes=2))
    row = _review(repo, "mac_traffic", "nb", BASE, BASE + timedelta(hours=1))
    assert row is not None
    assert (row["state"], row["has_bounds"], row["nobounds_count"]) == ("NoBounds", False, 2)
    assert row["features"] == ["out_conn_count"]


def test_review_conn_alias_and_canonical_preference(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    _bound(c, "netcap", SID)  # alias-only bounds
    _anomaly(c, "conn", SID, "BoundViolation", BASE + timedelta(minutes=1), features=["packet_count"])
    row = _review(repo, "conn", SID, BASE, BASE + timedelta(hours=1))
    assert row is not None
    assert (row["state"], row["has_bounds"], row["features"]) == ("BoundViolation", True, ["packet_count"])
    _bound(c, "conn", SID)  # canonical now exists: alias bounds are no longer selected
    _bound(c, "conn", "other")
    row = _review(repo, "conn", SID, BASE, BASE + timedelta(hours=1))
    assert row is not None
    assert (row["state"], row["has_bounds"], row["nobounds_count"]) == ("BoundViolation", True, 0)
    # Module-level canonical selection suppresses alias-only keys once any canonical bound exists.
    alias_only = "alias-only-after-canonical"
    _bound(c, "netcap", alias_only)
    _anomaly(c, "conn", alias_only, "BoundViolation", BASE + timedelta(minutes=1), features=["packet_count"])
    alias_row = _review(repo, "conn", alias_only, BASE, BASE + timedelta(hours=1))
    assert alias_row is not None
    assert (alias_row["state"], alias_row["has_bounds"], alias_row["nobounds_count"]) == ("NoBounds", False, 1)


def test_review_exact_literals_siblings_and_noise_10000(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    _bound(c, "conn", SID)
    _bound(c, "conn", SIBLING)
    _bound(c, "conn", LITERAL)
    _anomaly(c, "conn", SID, "BoundViolation", BASE + timedelta(minutes=1), features=["packet_count"])
    _anomaly(c, "conn", SIBLING, "BoundViolation", BASE + timedelta(minutes=1), features=["total_volume"])
    _anomaly(c, "conn", LITERAL, "BoundViolation", BASE + timedelta(minutes=1), features=["lit"])
    _anomaly(c, "proto_traffic", SID, "BoundViolation", BASE + timedelta(minutes=1), features=["foreign"])
    with c.cursor() as cursor:
        cursor.execute(
            "INSERT INTO anomalies SELECT 'noise-' || g, 'conn', 'noise-' || g, 'BoundViolation', "
            "%s, %s, '[\"noise\"]'::json, NULL, TRUE, NULL FROM generate_series(1, 10000) AS g",
            (BASE + timedelta(minutes=1), BASE + timedelta(minutes=1)),
        )
    c.commit()
    window = (BASE, BASE + timedelta(hours=1))
    assert _present_review(repo, "conn", SID, *window)["features"] == ["packet_count"]
    assert _present_review(repo, "conn", SIBLING, *window)["features"] == ["total_volume"]
    assert _present_review(repo, "conn", LITERAL, *window)["features"] == ["lit"]
    assert _review(repo, "conn", "lit%", *window) is None
    assert _review(repo, "conn", "x'; DROP TABLE bounds; --", *window) is None
    noise = _review(repo, "conn", "noise-77", *window)  # exact noise key: own compact NoBounds row only
    assert noise is not None and noise["state"] == "NoBounds" and noise["nobounds_count"] == 1
    # bounds table still exists
    assert _review(repo, "conn", SID, *window) is not None


def test_review_invalid_identity_and_window_rejected(evidence_pg: dict[str, Any]) -> None:
    repo = evidence_pg["repository"]
    with pytest.raises(ValueError):
        _review(repo, "other", "x", BASE, BASE + timedelta(hours=1))
    with pytest.raises(ValueError):
        _review(repo, "conn", "x" * 513, BASE, BASE + timedelta(hours=1))
    with pytest.raises(ValueError):
        _review(repo, "conn", "x", BASE, BASE)


def test_direct_evidence_inclusive_overlap_string_ignored_and_flags(evidence_pg: dict[str, Any]) -> None:
    c, repo = evidence_pg["connection"], evidence_pg["repository"]
    point = BASE + timedelta(minutes=5)
    _anomaly(c, "conn", SID, "BoundViolation", point, features=["packet_count", 7])
    _anomaly(c, "conn", SID, "BoundViolation", BASE + timedelta(minutes=6), features="ignored_string")
    _anomaly(c, "conn", SID, "FrequencyAnomaly", BASE + timedelta(minutes=7))
    _anomaly(c, "conn", SIBLING, "NoBounds", point)
    on_point = repo.query_selector_direct_evidence("conn", [SID], point, point)
    assert on_point[SID] == {"features": ["packet_count"], "state": "BoundViolation", "rhythm_anomaly": False}
    wide = repo.query_selector_direct_evidence("conn", [SID], BASE, BASE + timedelta(hours=1))
    assert wide[SID]["features"] == ["packet_count"] and wide[SID]["rhythm_anomaly"] is True
    nb = repo.query_selector_direct_evidence("conn", [SIBLING], point, point)
    assert nb[SIBLING] == {"features": [], "state": "NoBounds", "rhythm_anomaly": False}
    assert repo.query_selector_direct_evidence("mac_traffic", [SID], BASE, BASE + timedelta(hours=1))[SID] == {
        "features": [],
        "state": None,
        "rhythm_anomaly": False,
    }
