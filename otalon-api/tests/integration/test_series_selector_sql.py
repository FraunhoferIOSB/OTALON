"""Real selector SQL tests against an explicitly gated disposable PostgreSQL DB."""

from __future__ import annotations

import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import Mock

import psycopg2
import pytest
from psycopg2 import extensions, sql
from psycopg2.extras import Json

from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.timeseries_service import TimeseriesService

DISPOSABLE_DATABASE = "perf_disposable_a1"
DISPOSABLE_GATE = "OTALON_PERF_DISPOSABLE_PG"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


class TrackingPool:
    def __init__(self, pool: Any) -> None:
        self.pool = pool
        self.releases: list[tuple[Any, bool]] = []

    def getconn(self) -> Any:
        return self.pool.getconn()

    def putconn(self, connection: Any, close: bool = False) -> None:
        self.releases.append((connection, close))
        self.pool.putconn(connection, close=close)

    def closeall(self) -> None:
        self.pool.closeall()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.pool, name)


class TrackingCursor:
    def __init__(
        self,
        cursor: Any,
        fetch_lengths: list[int],
        executions: list[tuple[str, Any]],
        faults: list[str],
    ) -> None:
        self.cursor = cursor
        self.fetch_lengths = fetch_lengths
        self.executions = executions
        self.faults = faults

    def __enter__(self) -> TrackingCursor:
        self.cursor.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> Any:
        return self.cursor.__exit__(exc_type, exc_value, traceback)

    def execute(self, statement: Any, params: Any = None) -> Any:
        self.executions.append((str(statement), params))
        if self.faults and not str(statement).startswith("SET TRANSACTION"):
            # Real PostgreSQL UndefinedColumn raised by the server inside the owned transaction/read.
            return self.cursor.execute(self.faults.pop(0))
        return self.cursor.execute(statement, params)

    def fetchmany(self, size: int | None = None) -> list[Any]:
        rows = self.cursor.fetchmany(size)
        self.fetch_lengths.append(len(rows))
        return rows

    def __getattr__(self, name: str) -> Any:
        return getattr(self.cursor, name)


class TrackingConnection:
    def __init__(
        self,
        connection: Any,
        fetch_lengths: list[int],
        executions: list[tuple[str, Any]],
        faults: list[str],
    ) -> None:
        self.connection = connection
        self.fetch_lengths = fetch_lengths
        self.executions = executions
        self.faults = faults

    def cursor(self, *args: Any, **kwargs: Any) -> TrackingCursor:
        return TrackingCursor(self.connection.cursor(*args, **kwargs), self.fetch_lengths, self.executions, self.faults)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.connection, name)


class SelectorRepository(PostgresRepository):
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
        self.owned_connections: list[Any] = []
        # Statements substituted for the next owned-cursor read (after SET TRANSACTION) to raise a real SQL error.
        self.injected_faults: list[str] = []
        self.fetch_lengths: list[int] = []
        self.query_executions: list[tuple[str, Any]] = []
        # Statements executed through the owned-connection cursor (the actual iterator stream seam).
        self.cursor_executions: list[tuple[str, Any]] = []

    def _get_pool(self) -> Any:
        pool = super()._get_pool()
        if not isinstance(pool, TrackingPool):
            pool = TrackingPool(pool)
            self._pool = pool  # type: ignore[assignment]
        return pool

    def _execute_query(self, statement: str, params: Any = None) -> list[dict[str, Any]]:
        self.query_executions.append((statement, params))
        return super()._execute_query(statement, params)

    @contextmanager
    def connection(self):
        with super().connection() as connection:
            self.owned_connections.append(connection)
            yield TrackingConnection(connection, self.fetch_lengths, self.cursor_executions, self.injected_faults)


@pytest.fixture
def disposable_pg() -> Any:
    if os.environ.get(DISPOSABLE_GATE) != "1" or os.environ.get("OTALON_PERF_DISPOSABLE_DB") != DISPOSABLE_DATABASE:
        pytest.fail(
            "requires OTALON_PERF_DISPOSABLE_PG=1 and "
            f"OTALON_PERF_DISPOSABLE_DB={DISPOSABLE_DATABASE}; no live DB fallback is permitted"
        )

    connection = psycopg2.connect(
        host="127.0.0.1",
        port=5432,
        user="postgres",
        password="",
        dbname=DISPOSABLE_DATABASE,
        connect_timeout=5,
    )
    repository: SelectorRepository | None = None
    schema = f"perf_selector_{uuid.uuid4().hex}"
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), inet_server_addr()::text, host(inet_server_addr())")
            database, server_address, server_host = cursor.fetchone()
            assert database == DISPOSABLE_DATABASE
            assert server_address in {"127.0.0.1", "127.0.0.1/32"}
            assert server_host == "127.0.0.1"
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            cursor.execute("SET statement_timeout = '30s'")
            cursor.execute(
                "CREATE TABLE alarms ("
                "id varchar PRIMARY KEY, module varchar NOT NULL, start_timestamp timestamptz NOT NULL, "
                "end_timestamp timestamptz NOT NULL, series_ids json NOT NULL, primary_type json, "
                "enrichment json, is_active boolean, multi_type boolean)"
            )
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
            cursor.execute(
                "CREATE TABLE anomalies (id varchar PRIMARY KEY, module varchar NOT NULL, series_id varchar NOT NULL, "
                "anomaly_type varchar NOT NULL, start_ts timestamptz, end_ts timestamptz, "
                "violated_features json, violated_feature_details json, is_anomaly boolean, alarm_id varchar)"
            )
            cursor.execute(
                "CREATE TABLE devices (id bigint PRIMARY KEY, hostname varchar, "
                "product_name varchar, device_family varchar)"
            )
            cursor.execute(
                "CREATE TABLE network_interfaces (id bigint PRIMARY KEY, device_id bigint NOT NULL, "
                "mac_address varchar, ipv4_address inet, ipv6_address inet, subnet cidr, "
                "last_scan_at timestamptz, notes text, source text)"
            )
        connection.commit()

        repository = SelectorRepository()
        repository._dsn["options"] = f"-c search_path={schema} -c statement_timeout=30000"
        yield {"connection": connection, "repository": repository, "schema": schema}
    finally:
        if repository is not None and repository._pool is not None:
            repository._pool.closeall()
        connection.close()


def _insert_frequency(connection: Any, module: str, series_id: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO frequency_profiles VALUES (%s, %s, 1.0, 0.1, %s, %s, NULL, NULL)",
            (module, series_id, BASE, BASE),
        )
    connection.commit()


def _assert_owned_released(repository: SelectorRepository, pool: TrackingPool, owned: Any, offset: int) -> None:
    """Exactly one non-discarding release of ``owned`` since ``offset`` (pools may reuse a connection)."""
    assert owned.closed == 0
    assert owned.get_transaction_status() == extensions.TRANSACTION_STATUS_IDLE
    assert all(used is not owned for used in pool._used.values())
    assert any(idle is owned for idle in pool._pool)
    since = pool.releases[offset:]
    assert sum(connection is owned for connection, _close in since) == 1
    assert all(close is False for connection, close in since if connection is owned)


def _assert_owned_discarded(pool: TrackingPool, owned: Any, offset: int) -> None:
    assert owned.closed != 0
    assert all(used is not owned for used in pool._used.values())
    assert all(idle is not owned for idle in pool._pool)
    since = pool.releases[offset:]
    assert [(connection is owned, close) for connection, close in since if connection is owned] == [(True, True)]


def _insert_conn_profile(connection: Any, table: str, module: str, series_id: str) -> None:
    with connection.cursor() as cursor:
        if table == "frequency_profiles":
            cursor.execute(
                "INSERT INTO frequency_profiles VALUES (%s, %s, 1.0, 0.1, NULL, %s, NULL, NULL)",
                (module, series_id, BASE),
            )
        else:
            cursor.execute(
                "INSERT INTO bounds VALUES (%s, %s, '{}'::json, '{}'::json, %s, NULL, NULL)",
                (module, series_id, BASE),
            )
    connection.commit()


def _insert_device(connection: Any, device_id: int, interfaces: list[tuple[int, str]]) -> None:
    """Insert a device with ``(interface_id, ipv4_address)`` rows; addresses may carry a prefix."""
    with connection.cursor() as cursor:
        cursor.execute("INSERT INTO devices VALUES (%s, %s, NULL, NULL)", (device_id, f"host-{device_id}"))
        for interface_id, address in interfaces:
            cursor.execute(
                "INSERT INTO network_interfaces VALUES (%s, %s, %s, %s, NULL, NULL, NULL, NULL, NULL)",
                (interface_id, device_id, f"02:00:00:00:{device_id:02x}:{interface_id:02x}", address),
            )
    connection.commit()


def test_alarm_first50_explicit_load_more_restriction_and_empty_scope(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        for index in range(55):
            cursor.execute(
                "INSERT INTO alarms VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    f'quoted-"alarm-{index:02}',
                    "multi" if index == 54 else "conn",
                    BASE + timedelta(minutes=index),
                    BASE + timedelta(minutes=index + 1),
                    Json([f"key-{index}"]),
                    Json(["NoBounds"]),
                    Json({"mac": []}),
                    False,
                    False,
                ),
            )
    connection.commit()

    start, stop = BASE, BASE + timedelta(hours=2)
    default = repository.query_selector_alarm_scope(start, stop)
    assert len(default) == 50
    # 55 unique start timestamps ordered start DESC: the first 50 are 54 down to 5 (not 49..0).
    assert [row["id"] for row in default] == [f'quoted-"alarm-{index:02}' for index in range(54, 4, -1)]
    assert all(row["module"] in {"conn", "multi"} for row in default)
    # Explicit load-more: ID 2 is outside the first 50, ID 54 inside it; order is start DESC.
    default_ids = {row["id"] for row in default}
    assert f'quoted-"alarm-{2:02}' not in default_ids and f'quoted-"alarm-{54:02}' in default_ids
    explicit = repository.query_selector_alarm_scope(start, stop, [f'quoted-"alarm-{index:02}' for index in (2, 54)])
    assert [row["id"] for row in explicit] == [f'quoted-"alarm-{index:02}' for index in (54, 2)]
    restricted = repository.query_selector_alarm_scope(start, stop, [f'quoted-"alarm-{index:02}' for index in (2,)])
    assert [row["id"] for row in restricted] == [f'quoted-"alarm-{2:02}']
    assert repository.query_selector_alarm_scope(start, stop, []) == []


def test_profile_stream_flags_are_canonical_exact_and_batched(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    base = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2"
    ids = [f"{base}/{index}/443/Ethernet:IPv4:TCP" for index in range(251)]
    with connection.cursor() as cursor:
        for index, series_id in enumerate(ids):
            profile_series_id = f"{base}/{index}/*/Ethernet:IPv4:TCP" if index < 250 else "unrequested-profile"
            cursor.execute(
                "INSERT INTO frequency_profiles VALUES ('conn', %s, 1.0, 0.1, NULL, %s, NULL, NULL)",
                (profile_series_id, BASE),
            )
            cursor.execute(
                "INSERT INTO bounds VALUES ('netcap', %s, '{}'::json, '{}'::json, %s, NULL, NULL)",
                (series_id, BASE),
            )
        cursor.execute(
            "INSERT INTO frequency_profiles VALUES ('mac_traffic', 'mac-exact', 1.0, 0.1, NULL, %s, NULL, NULL)",
            (BASE,),
        )
        cursor.execute(
            "INSERT INTO bounds VALUES ('proto_traffic', 'proto-exact', '{}'::json, '{}'::json, %s, NULL, NULL)",
            (BASE,),
        )
    connection.commit()

    batches = list(repository.iter_selector_frequency_profiles("conn"))
    assert [len(batch) for batch in batches] == [250, 1]
    assert all(len(batch) <= 250 for batch in batches)
    assert all(set(row) == {"series_id", "has_frequency_profile"} for batch in batches for row in batch)
    assert repository.fetch_lengths and all(length <= 250 for length in repository.fetch_lengths)
    # PostgreSQL collation order differs from Python sorted(); compare with a real ORDER BY oracle.
    with connection.cursor() as cursor:
        cursor.execute("SELECT series_id FROM frequency_profiles WHERE module='conn' ORDER BY series_id ASC")
        oracle_order = [row[0] for row in cursor.fetchall()]
    connection.commit()
    assert [row["series_id"] for batch in batches for row in batch] == oracle_order
    assert len(oracle_order) == 251

    first_page = repository.query_selector_profile_flags("conn", ids[:250])
    last_page = repository.query_selector_profile_flags("conn", ids[250:])
    assert all(first_page[series_id] == {"profiled": True, "has_frequency_profile": True} for series_id in ids[:250])
    assert last_page[ids[250]] == {"profiled": False, "has_frequency_profile": False}
    assert repository.query_selector_profile_flags("mac_traffic", ["mac-exact", "missing"])["mac-exact"] == {
        "profiled": True,
        "has_frequency_profile": True,
    }
    assert repository.query_selector_profile_flags("mac_traffic", ["MAC-EXACT"])["MAC-EXACT"] == {
        "profiled": False,
        "has_frequency_profile": False,
    }
    assert repository.query_selector_profile_flags("proto_traffic", ["proto-exact"]) == {
        "proto-exact": {"profiled": True, "has_frequency_profile": False}
    }
    assert repository.query_selector_profile_flags("conn", ["netcap-only"])["netcap-only"] == {
        "profiled": False,
        "has_frequency_profile": False,
    }
    candidate_arrays = [
        params["candidate_ids"] for _statement, params in repository.query_executions if "candidate_ids" in params
    ]
    assert candidate_arrays and all(len(values) <= 250 for values in candidate_arrays)


def test_metadata_batches_filter_before_limit_keep_duplicates_and_all_interfaces(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        for device_id in range(1, 603):
            cursor.execute(
                "INSERT INTO devices VALUES (%s, %s, %s, %s)",
                (device_id, f"host-{device_id}", None, None),
            )
            if device_id == 1:
                first_ip = "192.168.0.1"
                cursor.execute(
                    "INSERT INTO network_interfaces VALUES (1, 1, '02:00:00:00:00:01', %s, NULL, %s, NULL, NULL, NULL)",
                    (first_ip, "192.168.0.0/24"),
                )
                cursor.execute(
                    "INSERT INTO network_interfaces VALUES "
                    "(2, 1, '02:00:00:00:00:02', '10.9.0.2', NULL, '10.9.0.0/24', NULL, NULL, NULL)"
                )
            elif device_id == 2:
                cursor.execute(
                    "INSERT INTO network_interfaces VALUES "
                    "(3, 2, '02:00:00:00:00:03', '192.168.0.1', NULL, '192.168.0.0/24', NULL, NULL, NULL)"
                )
            elif device_id == 602:
                cursor.execute(
                    "INSERT INTO network_interfaces VALUES "
                    "(4, 602, '02:00:00:00:06:02', '10.0.0.1', NULL, '10.0.0.0/24', NULL, NULL, NULL)"
                )
            else:
                cursor.execute(
                    "INSERT INTO network_interfaces VALUES (%s, %s, %s, %s, NULL, '192.168.0.0/24', NULL, NULL, NULL)",
                    (
                        device_id + 10,
                        device_id,
                        f"02:00:00:01:{device_id // 256:02x}:{device_id % 256:02x}",
                        f"192.168.0.{device_id % 200 + 2}",
                    ),
                )
    connection.commit()

    cursor_offset = len(repository.cursor_executions)
    query_offset = len(repository.query_executions)
    fetch_offset = len(repository.fetch_lengths)
    batches = list(repository.iter_selector_metadata_batches())
    device_rows = [row for batch, _interfaces in batches for row in batch]
    assert [len(batch) for batch, _interfaces in batches] == [250, 250, 101]
    assert [row["id"] for row in device_rows] == list(range(1, 602))
    assert all(len(batch) <= 250 for batch, _interfaces in batches)
    fetched = repository.fetch_lengths[fetch_offset:]
    assert fetched and all(length <= 250 for length in fetched)
    # The stream seam is cursor.execute, not _execute_query: instrument and assert both.
    assert repository.query_executions[query_offset:] == []
    device_reads = [
        (statement, params)
        for statement, params in repository.cursor_executions[cursor_offset:]
        if "SELECT d.* FROM devices d" in statement
    ]
    # Three nonempty batches (250/250/101) plus one empty exhaustion query.
    assert len(device_reads) == 4
    assert [params for _statement, params in device_reads] == [(250,), (250, 250), (500, 250), (601, 250)]
    assert all(params[-1] == 250 for _statement, params in device_reads)
    assert all("eligible.ipv4_address <<= '192.168.0.0/24'::cidr" in statement for statement, _params in device_reads)
    assert all("masklen(eligible.ipv4_address) = 32" in statement for statement, _params in device_reads)
    interface_reads = [
        statement
        for statement, _params in repository.cursor_executions[cursor_offset:]
        if "FROM network_interfaces WHERE device_id" in statement
    ]
    assert len(interface_reads) == 3
    first_batch_interfaces = batches[0][1]
    assert [row["id"] for row in first_batch_interfaces[1]] == [1, 2]
    assert batches[0][0][0]["hostname"] == "host-1"
    assert "602" not in {str(row["id"]) for row in device_rows}

    candidates = list(repository.iter_selector_metadata_batches(ips=["192.168.0.1"]))
    assert [row["id"] for batch, _interfaces in candidates for row in batch] == [1, 2]
    assert [row["id"] for batch, interfaces in candidates for row in interfaces[1]] == [1, 2]
    secondary = list(repository.iter_selector_metadata_batches(ips=["10.9.0.2"]))
    assert [row["id"] for batch, _interfaces in secondary for row in batch] == [1]
    assert [row["id"] for batch, interfaces in secondary for row in interfaces[1]] == [1, 2]
    exact_mac = list(repository.iter_selector_metadata_batches(macs=["02:00:00:00:00:01"]))
    assert [row["id"] for batch, _interfaces in exact_mac for row in batch] == [1]


def test_metadata_candidate_batches_cap_each_key_type(disposable_pg: Any) -> None:
    repository = disposable_pg["repository"]
    with pytest.raises(ValueError):
        list(repository.iter_selector_metadata_batches(ips=[f"ip-{index}" for index in range(251)]))
    with pytest.raises(ValueError):
        list(repository.iter_selector_metadata_batches(macs=[f"mac-{index}" for index in range(251)]))


def test_direct_evidence_json_null_arrays_no_bounds_rhythm_and_exact_overlap(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    keys = ["quoted/'series", "empty-array", "json-object", "rhythm-only", "outside-window"]
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO anomalies VALUES (%s, 'conn', %s, 'BoundViolation', %s, %s, %s, NULL, TRUE, %s)",
            (
                "quoted/'event",
                keys[0],
                BASE,
                BASE + timedelta(minutes=1),
                Json(["octets", "octets"]),
                "quoted-alarm-id",
            ),
        )
        cursor.execute(
            "INSERT INTO anomalies VALUES ('no-bounds-event', 'conn', %s, 'NoBounds', %s, %s, NULL, NULL, TRUE, NULL)",
            (keys[0], BASE, BASE + timedelta(minutes=1)),
        )
        cursor.execute(
            "INSERT INTO anomalies VALUES "
            "('empty-event', 'conn', %s, 'BoundViolation', %s, %s, '[]'::json, NULL, TRUE, NULL)",
            (keys[1], BASE, BASE + timedelta(minutes=1)),
        )
        cursor.execute(
            "INSERT INTO anomalies VALUES "
            "('object-event', 'conn', %s, 'BoundViolation', %s, %s, '{\"x\":1}'::json, NULL, TRUE, NULL)",
            (keys[2], BASE, BASE + timedelta(minutes=1)),
        )
        cursor.execute(
            "INSERT INTO anomalies VALUES "
            "('rhythm-event', 'conn', %s, 'AbsenceAnomaly', %s, %s, NULL, NULL, TRUE, NULL)",
            (keys[3], BASE, BASE + timedelta(minutes=1)),
        )
        cursor.execute(
            "INSERT INTO anomalies VALUES "
            "('outside-event', 'conn', %s, 'BoundViolation', %s, %s, '[\"ignored\"]'::json, NULL, TRUE, NULL)",
            (keys[4], BASE + timedelta(days=2), BASE + timedelta(days=2, minutes=1)),
        )
    connection.commit()

    evidence = repository.query_selector_direct_evidence("conn", keys, BASE, BASE + timedelta(hours=1))
    assert evidence[keys[0]] == {"features": ["octets"], "state": "NoBounds", "rhythm_anomaly": False}
    assert evidence[keys[1]] == {"features": [], "state": None, "rhythm_anomaly": False}
    assert evidence[keys[2]] == {"features": [], "state": None, "rhythm_anomaly": False}
    assert evidence[keys[3]] == {"features": [], "state": None, "rhythm_anomaly": True}
    assert evidence[keys[4]] == {"features": [], "state": None, "rhythm_anomaly": False}


def test_profile_iterator_early_close_exhaustion_and_real_error_discard(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        for index in range(251):
            cursor.execute(
                "INSERT INTO frequency_profiles VALUES ('mac_traffic', %s, 1.0, 0.1, NULL, %s, NULL, NULL)",
                (f"lifecycle-{index:03}", BASE),
            )
    connection.commit()

    pool = repository._get_pool()
    release_offset = len(pool.releases)
    iterator = repository.iter_selector_frequency_profiles("mac_traffic")
    first = next(iterator)
    assert len(first) == 250
    early_owned = repository.owned_connections[-1]
    assert early_owned.get_transaction_status() == extensions.TRANSACTION_STATUS_INTRANS
    iterator.close()
    _assert_owned_released(repository, pool, early_owned, release_offset)

    release_offset = len(pool.releases)
    exhausted = list(repository.iter_selector_frequency_profiles("mac_traffic"))
    assert [len(batch) for batch in exhausted] == [250, 1]
    exhausted_owned = repository.owned_connections[-1]
    _assert_owned_released(repository, pool, exhausted_owned, release_offset)

    release_offset = len(pool.releases)
    repository.injected_faults.append("SELECT selector_injected_missing_column")
    with pytest.raises(psycopg2.errors.UndefinedColumn):
        list(repository.iter_selector_frequency_profiles("mac_traffic"))
    failed_owned = repository.owned_connections[-1]
    _assert_owned_discarded(pool, failed_owned, release_offset)
    assert repository.injected_faults == []


def test_metadata_iterator_early_close_exhaustion_and_real_error_discard(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    for device_id in range(1, 253):
        _insert_device(connection, device_id, [(device_id, f"192.168.0.{device_id % 200 + 2}/32")])

    pool = repository._get_pool()
    release_offset = len(pool.releases)
    iterator = repository.iter_selector_metadata_batches()
    first_devices, first_interfaces = next(iterator)
    assert len(first_devices) == 250
    assert [row["id"] for row in first_interfaces[1]] == [1]
    early_owned = repository.owned_connections[-1]
    assert early_owned.get_transaction_status() == extensions.TRANSACTION_STATUS_INTRANS
    iterator.close()
    _assert_owned_released(repository, pool, early_owned, release_offset)

    release_offset = len(pool.releases)
    exhausted = list(repository.iter_selector_metadata_batches())
    assert [len(devices) for devices, _interfaces in exhausted] == [250, 2]
    exhausted_owned = repository.owned_connections[-1]
    _assert_owned_released(repository, pool, exhausted_owned, release_offset)

    release_offset = len(pool.releases)
    repository.injected_faults.append("SELECT selector_injected_missing_column")
    with pytest.raises(psycopg2.errors.UndefinedColumn):
        list(repository.iter_selector_metadata_batches())
    failed_owned = repository.owned_connections[-1]
    _assert_owned_discarded(pool, failed_owned, release_offset)
    assert repository.injected_faults == []


def test_metadata_eligibility_requires_host_only_member_but_returns_all_interfaces(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    # Device 1: prefix-only '/24' (ip_address('192.168.0.10/24') raises in the legacy source) -> rejected.
    _insert_device(connection, 1, [(1, "192.168.0.10/24")])
    # Device 2: separate eligible /32 plus a /24 interface: eligible, every interface returned in id order.
    _insert_device(connection, 2, [(2, "192.168.0.10/24"), (3, "192.168.0.11/32"), (4, "10.9.0.2/32")])
    # Device 3: first competing device for the same candidate address, eligible via a /32 member.
    _insert_device(connection, 3, [(5, "192.168.0.10/32")])

    everything = list(repository.iter_selector_metadata_batches())
    assert [row["id"] for devices, _interfaces in everything for row in devices] == [2, 3]
    interfaces_by_device = {
        device_id: [row["id"] for row in rows]
        for _devices, interfaces in everything
        for device_id, rows in interfaces.items()
    }
    assert interfaces_by_device == {2: [2, 3, 4], 3: [5]}

    # Candidate IP compare preserves prefix strings: '192.168.0.10/24' is a different key than the host.
    by_prefix = list(repository.iter_selector_metadata_batches(ips=["192.168.0.10/24"]))
    assert [row["id"] for devices, _interfaces in by_prefix for row in devices] == [2]
    by_host = list(repository.iter_selector_metadata_batches(ips=["192.168.0.10"]))
    assert [row["id"] for devices, _interfaces in by_host for row in devices] == [3]
    secondary = list(repository.iter_selector_metadata_batches(ips=["10.9.0.2"]))
    assert [row["id"] for devices, _interfaces in secondary for row in devices] == [2]
    assert [row["id"] for _devices, interfaces in secondary for row in interfaces[2]] == [2, 3, 4]
    mixed = list(repository.iter_selector_metadata_batches(ips=["192.168.0.11", "192.168.0.99/24"]))
    assert [row["id"] for devices, _interfaces in mixed for row in devices] == [2]


def _conn_oracle_service(repository: SelectorRepository) -> TimeseriesService:
    return TimeseriesService(Mock(), Mock(), repository)


def test_conn_profile_flags_match_service_oracle_across_chunks_and_slash_protocol(disposable_pg: Any) -> None:
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    base = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2"
    proto = "Ethernet:IPv4:TCP"
    slash = "Ethernet:IPv4:TCP/HTTP"
    same_base = [f"{base}/{port}/443/{proto}" for port in range(125)]
    slash_base = [f"{base}/{port}/443/{slash}" for port in (80, 81)]
    bounds_base = "02:00:00:00:00:03/02:00:00:00:00:04/0/6/192.0.2.3/192.0.2.4"
    bounds_only = [f"{bounds_base}/{port}/53/{proto}" for port in (1, 2)]
    unknown_base = "02:00:00:00:00:05/02:00:00:00:00:06/0/6/192.0.2.5/192.0.2.6"
    unknown = [f"{unknown_base}/1/2/{proto}", f"{unknown_base}/3/4/{proto}"]
    alias_base = "02:aa:00:00:00:07/02:bb:00:00:00:08/0/6/192.0.2.7/192.0.2.8"
    assert alias_base != alias_base.upper()
    aliased = [f"{alias_base}/1/2/{proto}", f"{alias_base.upper()}/1/2/{proto}"]
    requested = same_base + slash_base + bounds_only + unknown + aliased
    assert len(requested) == len(set(requested))

    _insert_conn_profile(connection, "frequency_profiles", "conn", f"{base}/100/*/{proto}")
    _insert_conn_profile(connection, "bounds", "conn", f"{bounds_base}/*/*/{proto}")
    _insert_conn_profile(connection, "bounds", "conn", f"{base}/80/*/{slash}")
    # Canonical-alias negatives: another module, a different MAC casing, and a non-candidate port key.
    _insert_conn_profile(connection, "frequency_profiles", "mac_traffic", f"{unknown_base}/*/*/{proto}")
    _insert_conn_profile(connection, "bounds", "netcap", f"{unknown_base}/*/*/{proto}")
    _insert_conn_profile(connection, "frequency_profiles", "conn", f"{alias_base.upper()}/*/*/{proto}")
    _insert_conn_profile(connection, "bounds", "conn", f"{unknown_base}/9/9/{proto}")

    query_offset = len(repository.query_executions)
    flags = repository.query_selector_profile_flags("conn", requested)
    arrays = [params["candidate_ids"] for _statement, params in repository.query_executions[query_offset:]]
    assert len(arrays) >= 2 and all(len(values) <= 250 for values in arrays)

    oracle = _conn_oracle_service(repository).profiled_series_ids(requested)
    assert {series_id for series_id in requested if flags[series_id]["profiled"]} == oracle
    assert list(flags) == requested
    assert all(flags[series_id] == {"profiled": True, "has_frequency_profile": True} for series_id in same_base)
    assert all(flags[series_id] == {"profiled": True, "has_frequency_profile": False} for series_id in slash_base)
    assert all(flags[series_id] == {"profiled": True, "has_frequency_profile": False} for series_id in bounds_only)
    assert all(flags[series_id] == {"profiled": False, "has_frequency_profile": False} for series_id in unknown)
    # Exact MAC casing: only the upper-case alias key has a frequency profile.
    assert flags[aliased[0]] == {"profiled": False, "has_frequency_profile": False}
    assert flags[aliased[1]] == {"profiled": True, "has_frequency_profile": True}
