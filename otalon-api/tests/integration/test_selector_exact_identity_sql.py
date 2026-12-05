"""Exact selector identity EXISTS SQL against an explicitly gated disposable PostgreSQL DB.

Synthetic values only. Requires OTALON_PERF_DISPOSABLE_PG=1 and
OTALON_PERF_DISPOSABLE_DB=perf_disposable_a1 (localhost); no live fallback.
The fixture only creates a uniquely named schema and ends rolled back / closed;
the parent removes the whole disposable container.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import psycopg2
import pytest
from psycopg2 import sql

from otalon_api.repositories.postgres_repo import PostgresRepository

DISPOSABLE_DATABASE = "perf_disposable_a1"
DISPOSABLE_GATE = "OTALON_PERF_DISPOSABLE_PG"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)

CONCRETE = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/1000/80/Ethernet:IP:TCP"
WILDCARD = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/*/80/Ethernet:IP:TCP"
SIBLING = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.168.0.1/192.168.0.2/2000/80/Ethernet:IP:TCP"
INJECTION = "x'; DROP TABLE bounds; --"


@pytest.fixture
def exact_pg() -> Iterator[dict[str, Any]]:
    if os.environ.get(DISPOSABLE_GATE) != "1" or os.environ.get("OTALON_PERF_DISPOSABLE_DB") != DISPOSABLE_DATABASE:
        pytest.fail(
            "requires OTALON_PERF_DISPOSABLE_PG=1 and "
            f"OTALON_PERF_DISPOSABLE_DB={DISPOSABLE_DATABASE}; no live DB fallback is permitted"
        )
    connection = psycopg2.connect(
        host="127.0.0.1", port=5432, user="postgres", password="", dbname=DISPOSABLE_DATABASE, connect_timeout=5
    )
    repository: PostgresRepository | None = None
    schema = f"perf_exact_{uuid.uuid4().hex}"
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), host(inet_server_addr())")
            database, server_host = cursor.fetchone()
            assert database == DISPOSABLE_DATABASE
            assert server_host == "127.0.0.1"
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            cursor.execute(
                "CREATE TABLE frequency_profiles ("
                "module varchar NOT NULL, series_id varchar NOT NULL, mean_interval double precision NOT NULL, "
                "std_interval double precision NOT NULL, last_seen timestamptz, trained_at timestamptz NOT NULL, "
                "tolerance_factor_override double precision, absence_factor_override double precision, "
                "PRIMARY KEY (module, series_id))"
            )
            cursor.execute(
                "CREATE TABLE bounds (module varchar NOT NULL, series_id varchar NOT NULL, "
                "lower_bounds json, upper_bounds json, trained_at timestamptz, "
                "first_ts timestamptz, last_ts timestamptz)"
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


def _frequency(connection: Any, module: str, series_id: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO frequency_profiles VALUES (%s, %s, 1.0, 0.1, NULL, %s, NULL, NULL)",
            (module, series_id, BASE),
        )
    connection.commit()


def test_exact_bounds_and_frequency_flags_are_independent(exact_pg: dict[str, Any]) -> None:
    connection, repo = exact_pg["connection"], exact_pg["repository"]
    _bound(connection, "conn", CONCRETE)
    _frequency(connection, "conn", WILDCARD)
    assert repo.query_selector_exact_identity("conn", CONCRETE) == {"has_bounds": True, "has_frequency_profile": False}
    assert repo.query_selector_exact_identity("conn", WILDCARD) == {"has_bounds": False, "has_frequency_profile": True}


def test_sibling_missing_and_other_module_are_false(exact_pg: dict[str, Any]) -> None:
    connection, repo = exact_pg["connection"], exact_pg["repository"]
    _bound(connection, "conn", WILDCARD)
    _frequency(connection, "conn", WILDCARD)
    none = {"has_bounds": False, "has_frequency_profile": False}
    assert repo.query_selector_exact_identity("conn", SIBLING) == none
    assert repo.query_selector_exact_identity("conn", CONCRETE) == none
    assert repo.query_selector_exact_identity("conn", "missing") == none
    assert repo.query_selector_exact_identity("mac_traffic", WILDCARD) == none


def test_mac_proto_exact_only_no_alias_or_case_or_substring(exact_pg: dict[str, Any]) -> None:
    connection, repo = exact_pg["connection"], exact_pg["repository"]
    _frequency(connection, "mac_traffic", "aa:bb:cc:dd:ee:ff")
    _bound(connection, "proto_traffic", "123456")
    none = {"has_bounds": False, "has_frequency_profile": False}
    assert repo.query_selector_exact_identity("mac_traffic", "aa:bb:cc:dd:ee:ff")["has_frequency_profile"] is True
    assert repo.query_selector_exact_identity("mac_traffic", "AA:BB:CC:DD:EE:FF") == none
    assert repo.query_selector_exact_identity("mac_traffic", "aa:bb:cc:dd:ee") == none
    assert repo.query_selector_exact_identity("proto_traffic", "123456")["has_bounds"] is True
    assert repo.query_selector_exact_identity("proto_traffic", "12345") == none
    assert repo.query_selector_exact_identity("proto_traffic", "Ethernet:IP") == none


def test_injection_and_literal_strings_are_data_only(exact_pg: dict[str, Any]) -> None:
    connection, repo = exact_pg["connection"], exact_pg["repository"]
    _bound(connection, "conn", "literal%_series")
    assert repo.query_selector_exact_identity("conn", INJECTION) == {
        "has_bounds": False,
        "has_frequency_profile": False,
    }
    assert repo.query_selector_exact_identity("conn", "literal%_series")["has_bounds"] is True
    assert repo.query_selector_exact_identity("conn", "literal%")["has_bounds"] is False
    # Bounds table still exists and is intact.
    assert repo.query_selector_exact_identity("conn", "literal%_series")["has_bounds"] is True


def test_invalid_module_and_oversize_id_rejected_before_sql(exact_pg: dict[str, Any]) -> None:
    repo = exact_pg["repository"]
    with pytest.raises(ValueError):
        repo.query_selector_exact_identity("other", "x")
    with pytest.raises(ValueError):
        repo.query_selector_exact_identity("conn", "x" * 513)
