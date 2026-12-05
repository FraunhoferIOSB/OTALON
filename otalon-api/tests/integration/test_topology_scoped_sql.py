"""Real disposable-PostgreSQL evidence for scoped topology iterators."""

from __future__ import annotations

import os
import random
import uuid
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any

import psycopg2
import pytest
from psycopg2 import extensions, sql

from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.topology_service import TopologyService

_oracle_path = Path(__file__).parents[1] / "unit" / "topology_legacy_oracle.py"
_oracle_spec = spec_from_file_location("topology_legacy_oracle", _oracle_path)
assert _oracle_spec is not None and _oracle_spec.loader is not None
_oracle_module = module_from_spec(_oracle_spec)
_oracle_spec.loader.exec_module(_oracle_module)
LegacyTopologyService = _oracle_module.LegacyTopologyService

DISPOSABLE_DATABASE = "perf_disposable_a1"
DISPOSABLE_GATE = "OTALON_PERF_DISPOSABLE_PG"


class CursorInstrumentation:
    def __init__(self):
        self.executions: list[tuple[str, Any]] = []
        self.fetch_lengths: list[int] = []
        self.fail_once = None
        self.failed = False
        self.connections: list[Any] = []
        self.interface_failed = False

    def before_execute(self, query, params, raw_cursor):
        statement = query.decode() if isinstance(query, bytes) else str(query)
        self.executions.append((statement, params))
        if not self.failed and self.fail_once is not None and self.fail_once(statement, params):
            self.failed = True
            if "FROM network_interfaces WHERE device_id = ANY(%s)" in statement:
                self.interface_failed = True
            # Raise a real PostgreSQL error so SAVEPOINT recovery must clear
            # the transaction's failed state, not just catch a Python exception.
            raw_cursor.execute("SELECT nonexistent_perf_topology_column")


class CursorProxy:
    def __init__(self, cursor, instrumentation):
        self._cursor = cursor
        self._instrumentation = instrumentation

    def __enter__(self):
        self._cursor.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return self._cursor.__exit__(exc_type, exc_value, traceback)

    def execute(self, query, params=None):
        self._instrumentation.before_execute(query, params, self._cursor)
        return self._cursor.execute(query, params)

    def fetchmany(self, size=None):
        rows = self._cursor.fetchmany(size)
        self._instrumentation.fetch_lengths.append(len(rows))
        return rows

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class ConnectionProxy:
    def __init__(self, connection, instrumentation):
        self._connection = connection
        self._instrumentation = instrumentation

    def cursor(self, *args, **kwargs):
        return CursorProxy(self._connection.cursor(*args, **kwargs), self._instrumentation)

    def __getattr__(self, name):
        return getattr(self._connection, name)


class InstrumentedPostgresRepository(PostgresRepository):
    """Observe real cursor traffic without replacing the SQL executor/results."""

    def __init__(self):
        super().__init__(
            host="127.0.0.1",
            port=5432,
            user="postgres",
            password="",
            database=DISPOSABLE_DATABASE,
            min_connections=1,
            max_connections=2,
        )
        self.instrumentation = CursorInstrumentation()

    @contextmanager
    def connection(self):
        with super().connection() as connection:
            self.instrumentation.connections.append(connection)
            yield ConnectionProxy(connection, self.instrumentation)


@pytest.fixture
def disposable_pg():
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
    repository = None
    schema = f"perf_topology_{uuid.uuid4().hex}"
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
                "CREATE TABLE devices ("
                "id integer PRIMARY KEY, vendor text, device_family text, "
                "device_type text, device_role text, description text)"
            )
            cursor.execute(
                "CREATE TABLE network_interfaces ("
                "id integer PRIMARY KEY, device_id integer NOT NULL, "
                "mac_address varchar, ipv4_address inet, ipv6_address inet, "
                "subnet cidr, last_scan_at timestamptz, notes text, source text)"
            )
        connection.commit()

        repository = InstrumentedPostgresRepository()
        repository._dsn["options"] = f"-c search_path={schema} -c statement_timeout=30000"
        yield {"connection": connection, "repository": repository, "schema": schema}
    finally:
        if repository is not None and repository._pool is not None:
            repository._pool.closeall()
        connection.close()


def _insert_device(cursor, device_id, family=None):
    cursor.execute(
        "INSERT INTO devices "
        "(id, vendor, device_family, device_type, device_role, description) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (device_id, "synthetic", family or f"Device {device_id}", "", "", "isolated test row"),
    )


def _insert_interface(
    cursor,
    interface_id,
    device_id,
    *,
    mac="02:00:00:00:00:01",
    ipv4="10.250.0.1",
    subnet="10.250.0.0/24",
):
    cursor.execute(
        "INSERT INTO network_interfaces "
        "(id, device_id, mac_address, ipv4_address, ipv6_address, subnet, "
        "last_scan_at, notes, source) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            interface_id,
            device_id,
            mac,
            ipv4,
            "2001:db8::1",
            subnet,
            None,
            f"interface {interface_id}",
            "topology-test",
        ),
    )


def _all_inventory(repository):
    rows = []
    interfaces = {}
    for batch_rows, batch_interfaces in repository.iter_topology_inventory_batches():
        rows.extend(batch_rows)
        interfaces.update(batch_interfaces)
    return rows, interfaces


def _assert_pool_idle(repository):
    pool = repository._pool
    assert pool is not None
    connection = pool.getconn()
    try:
        assert connection.get_transaction_status() == extensions.TRANSACTION_STATUS_IDLE
    finally:
        pool.putconn(connection)


def _pool_owns(repository, owned):
    return any(used is owned for used in repository._pool._used.values())


def _assert_owned_connection_released(repository, owned):
    """The exact owned connection is IDLE, idle-pooled and no longer pool-used.

    Checking only that ``pool.getconn()`` returns an idle connection is a
    false-green because it may hand back a different connection.
    """
    assert owned.closed == 0
    assert owned.get_transaction_status() == extensions.TRANSACTION_STATUS_IDLE
    assert not _pool_owns(repository, owned)
    assert any(idle is owned for idle in repository._pool._pool)


def test_inventory_batches_are_numeric_bounded_complete_and_interface_ordered(disposable_pg):
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        assert list(repository.iter_topology_inventory_batches()) == []
        _assert_pool_idle(repository)
        device_ids = list(range(1, 602))
        random.Random(9817).shuffle(device_ids)
        for device_id in device_ids:
            _insert_device(cursor, device_id, f"Inventory {device_id:04d}")
            _insert_interface(
                cursor,
                device_id * 10 + 2,
                device_id,
                ipv4=f"10.20.{device_id // 250}.{(device_id - 1) % 250 + 1}",
                mac=f"02:20:00:00:{device_id // 250:02x}:{device_id % 250:02x}",
            )
            _insert_interface(
                cursor,
                device_id * 10 + 1,
                device_id,
                ipv4=f"10.21.{device_id // 250}.{(device_id - 1) % 250 + 1}",
                mac=f"02:21:00:00:{device_id // 250:02x}:{device_id % 250:02x}",
            )
    connection.commit()

    batches = list(repository.iter_topology_inventory_batches())
    batch_rows = [rows for rows, _interfaces in batches]
    actual_ids = [row["id"] for rows in batch_rows for row in rows]
    assert [len(rows) for rows in batch_rows] == [250, 250, 101]
    assert all(len(rows) <= 250 for rows in batch_rows)
    assert actual_ids == list(range(1, 602))
    assert len(actual_ids) == 601
    for rows, interfaces_by_id in batches:
        ids = [row["id"] for row in rows]
        assert len(ids) == len(set(ids))
        for device_id in ids:
            interfaces = interfaces_by_id[device_id]
            assert [row["id"] for row in interfaces] == [device_id * 10 + 1, device_id * 10 + 2]
            assert all(
                set(row)
                >= {
                    "id",
                    "device_id",
                    "mac_address",
                    "ipv4_address",
                    "ipv6_address",
                    "subnet",
                    "last_scan_at",
                    "notes",
                    "source",
                }
                for row in interfaces
            )
    device_selects = [
        (statement, params)
        for statement, params in repository.instrumentation.executions
        if statement.startswith("SELECT * FROM devices")
    ]
    # One empty read, then three populated keyset pages and terminal empty page.
    assert len(device_selects) == 5
    assert all("ORDER BY id ASC LIMIT %s" in statement for statement, _params in device_selects)
    assert [params for _statement, params in device_selects] == [(250,), (250,), (250, 250), (500, 250), (601, 250)]
    assert all(params[-1] == 250 for _statement, params in device_selects)
    assert all(length <= 250 for length in repository.instrumentation.fetch_lengths)
    _assert_pool_idle(repository)


def test_candidate_sql_bounds_or_keys_preserves_all_interfaces_and_exact_ip_forms(disposable_pg):
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    ip_keys = [f"10.{index // 256}.{index // 2}.{index % 250 + 1}" for index in range(130)]
    mac_keys = [f"02:10:00:00:{index // 250:02x}:{index % 250:02x}" for index in range(130)]
    with connection.cursor() as cursor:
        for index, ip_address in enumerate(ip_keys):
            device_id = index + 1
            _insert_device(cursor, device_id)
            if device_id == 1:
                _insert_interface(cursor, 10, device_id, ipv4="10.99.0.1", mac="02:99:00:00:00:01")
                _insert_interface(cursor, 11, device_id, ipv4=ip_address, mac="02:99:00:00:00:02")
            else:
                _insert_interface(cursor, device_id * 10, device_id, ipv4=ip_address)
        for index, mac_address in enumerate(mac_keys):
            device_id = 131 + index
            _insert_device(cursor, device_id)
            stored_mac = f" {mac_address.replace(':', '-').upper()} " if index == 0 else mac_address
            _insert_interface(
                cursor,
                device_id * 10,
                device_id,
                ipv4=f"10.30.{index // 250}.{index % 250 + 1}",
                mac=stored_mac,
            )
        _insert_device(cursor, 261, "Dual-key row")
        _insert_interface(cursor, 2610, 261, ipv4=ip_keys[0], mac=mac_keys[-1])
        _insert_device(cursor, 262, "Irrelevant row")
        _insert_interface(cursor, 2620, 262, ipv4="10.99.1.6", mac="02:99:00:00:02:62")

        _insert_device(cursor, 263, "host address")
        _insert_interface(cursor, 2630, 263, ipv4="10.250.0.10")
        _insert_device(cursor, 264, "subnet-only address")
        _insert_interface(cursor, 2640, 264, ipv4="10.250.0.11/24")
    connection.commit()

    all_rows, all_interfaces = _all_inventory(repository)
    emitted_host = str(all_interfaces[263][0]["ipv4_address"])
    emitted_prefix = str(all_interfaces[264][0]["ipv4_address"])
    assert emitted_host
    assert emitted_prefix
    assert emitted_host == str(all_interfaces[263][0]["ipv4_address"])

    query_ips = sorted(set(ip_keys + [emitted_host, "10.250.0.11"]))
    query_macs = sorted(set(mac_keys))
    candidate_batches = list(repository.iter_topology_candidate_devices(query_ips, query_macs))
    candidate_rows = [row for rows, _interfaces in candidate_batches for row in rows]
    admitted_ids = [row["id"] for row in candidate_rows]
    assert set(admitted_ids) == set(range(1, 262)) | {263}
    # The single UNION relation yields each admitted device exactly once; the
    # former per-chunk duplicate of the dual-key row is redundant by design.
    assert admitted_ids.count(261) == 1
    assert admitted_ids == sorted(admitted_ids)
    assert 262 not in admitted_ids
    assert 264 not in admitted_ids
    first_device_interfaces = next(
        interfaces[1] for rows, interfaces in candidate_batches if any(row["id"] == 1 for row in rows)
    )
    assert [row["id"] for row in first_device_interfaces] == [10, 11]
    assert first_device_interfaces[0]["ipv4_address"] == "10.99.0.1"
    normalized_device = next(row for rows, _interfaces in candidate_batches for row in rows if row["id"] == 131)
    assert normalized_device["id"] == 131
    assert all(len(rows) <= 250 for rows, _interfaces in candidate_batches)

    # One scoped UNION relation covers every key (130+ IPs and 130 MACs) in a
    # single statement; there is no per-250-key chunk repetition.
    predicate_statements = [
        (statement, params)
        for statement, params in repository.instrumentation.executions
        if "JOIN devices d ON d.id = c.device_id" in statement and "ORDER BY d.id ASC" in statement
    ]
    assert len(predicate_statements) == 1
    statement, params = predicate_statements[0]
    assert "FROM unnest(%s::text[]) AS ip_keys(ip_key)" in statement
    assert "FROM unnest(%s::text[]) AS mac_keys(mac_key)" in statement
    assert "UNION" in statement
    assert "EXISTS (SELECT 1 FROM network_interfaces ni" not in statement
    arrays = [value for value in params if isinstance(value, list)]
    assert len(arrays) == 2
    assert set(arrays[0]) == set(query_ips)
    assert set(arrays[1]) == set(query_macs)
    assert set().union(*arrays) == set(query_ips) | set(query_macs)
    assert len(query_ips) + len(query_macs) > 250
    assert (
        "CASE WHEN masklen(ni.ipv4_address) = 32 THEN host(ni.ipv4_address)" in statement
        and "ELSE ni.ipv4_address::text END) = ip_keys.ip_key" in statement
    )
    assert "lower(replace(regexp_replace" in statement and "= mac_keys.mac_key" in statement
    # Only the interface batch reads follow the single named-cursor fetch stream.
    assert all(length <= 250 for length in repository.instrumentation.fetch_lengths)
    assert emitted_prefix not in query_ips

    # Compare the independent legacy loader and scoped loader using exact emitted keys.
    legacy_service = LegacyTopologyService(repository, None, None)
    legacy_nodes, legacy_ip_index, _legacy_mac_index = legacy_service._load_stations()
    scoped_service = TopologyService(repository, None, None)
    _nodes, ip_index, _mac_index, failed = scoped_service._load_topology_candidates(
        {emitted_host, "10.250.0.11"}, set()
    )
    filtered_legacy_index = {
        key: value for key, value in legacy_ip_index.items() if key in {emitted_host, "10.250.0.11"}
    }
    assert failed is False
    assert ip_index == filtered_legacy_index == {emitted_host: 263}
    assert "263" in legacy_nodes
    assert "10.250.0.11" not in legacy_ip_index
    assert emitted_prefix not in {emitted_host, "10.250.0.11"}

    empty_key_results = list(repository.iter_topology_candidate_devices([], []))
    assert empty_key_results == []


def test_candidate_stream_orders_interfaces_and_admits_ip_or_mac_rows(disposable_pg):
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        _insert_device(cursor, 1, "IP and MAC")
        _insert_interface(cursor, 12, 1, ipv4="10.70.0.2", mac="02:70:00:00:00:02")
        _insert_interface(cursor, 11, 1, ipv4="10.70.0.1", mac="02:70:00:00:00:01")
        _insert_device(cursor, 2, "IP only")
        _insert_interface(cursor, 21, 2, ipv4="10.70.0.3", mac="02:70:00:00:00:03")
        _insert_device(cursor, 3, "MAC only")
        _insert_interface(cursor, 31, 3, ipv4="10.70.0.4", mac="02:70:00:00:00:04")
        _insert_device(cursor, 4, "irrelevant")
        _insert_interface(cursor, 41, 4, ipv4="10.70.0.5", mac="02:70:00:00:00:05")
    connection.commit()

    batches = list(repository.iter_topology_candidate_devices(["10.70.0.1", "10.70.0.3"], ["02:70:00:00:00:04"]))
    assert [row["id"] for rows, _interfaces in batches for row in rows] == [1, 2, 3]
    assert [row["id"] for row in batches[0][1][1]] == [11, 12]
    assert 4 not in {row["id"] for rows, _interfaces in batches for row in rows}


def test_inventory_iterator_keeps_repeatable_read_snapshot_and_returns_idle_connection(disposable_pg):
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        for device_id in range(1, 252):
            _insert_device(cursor, device_id)
            _insert_interface(
                cursor,
                device_id * 10,
                device_id,
                ipv4=f"10.40.{device_id // 250}.{(device_id - 1) % 250 + 1}",
            )
    connection.commit()

    iterator = repository.iter_topology_inventory_batches()
    first_rows, _first_interfaces = next(iterator)
    assert [row["id"] for row in first_rows] == list(range(1, 251))
    with connection.cursor() as cursor:
        _insert_device(cursor, 10000, "inserted after snapshot")
        _insert_interface(cursor, 100000, 10000, ipv4="10.40.39.16")
    connection.commit()

    visible_batches = list(iterator)
    visible = [device["id"] for batch, _interfaces in visible_batches for device in batch]
    assert visible == [251]
    assert all("10000" not in {str(device["id"]) for device in batch} for batch, _ in visible_batches)
    assert repository.instrumentation.connections
    assert repository.instrumentation.connections[-1].get_transaction_status() == extensions.TRANSACTION_STATUS_IDLE
    _assert_pool_idle(repository)
    _assert_owned_connection_released(repository, repository.instrumentation.connections[-1])

    fresh_rows, fresh_interfaces = _all_inventory(repository)
    assert 10000 in {row["id"] for row in fresh_rows}
    assert [row["id"] for row in fresh_interfaces[10000]] == [100000]
    _assert_pool_idle(repository)

    closed_iterator = repository.iter_topology_inventory_batches()
    next(closed_iterator)
    owned_inventory = repository.instrumentation.connections[-1]
    assert owned_inventory.get_transaction_status() == extensions.TRANSACTION_STATUS_INTRANS
    assert _pool_owns(repository, owned_inventory)
    closed_iterator.close()
    _assert_pool_idle(repository)
    assert repository.instrumentation.connections[-1].get_transaction_status() == extensions.TRANSACTION_STATUS_IDLE
    _assert_owned_connection_released(repository, owned_inventory)

    candidate_ips = [f"10.40.0.{index}" for index in range(1, 11)]
    full_candidate_batches = list(repository.iter_topology_candidate_devices(candidate_ips, []))
    assert [row["id"] for rows, _interfaces in full_candidate_batches for row in rows] == list(range(1, 11))
    _assert_owned_connection_released(repository, repository.instrumentation.connections[-1])

    closed_candidates = repository.iter_topology_candidate_devices(candidate_ips, [])
    first_candidate_rows, _candidate_interfaces = next(closed_candidates)
    assert [row["id"] for row in first_candidate_rows] == list(range(1, 11))
    owned_candidate = repository.instrumentation.connections[-1]
    assert owned_candidate.get_transaction_status() == extensions.TRANSACTION_STATUS_INTRANS
    assert _pool_owns(repository, owned_candidate)
    closed_candidates.close()
    _assert_pool_idle(repository)
    _assert_owned_connection_released(repository, owned_candidate)


def test_interface_savepoint_failure_continues_and_device_sql_failure_propagates(disposable_pg):
    connection = disposable_pg["connection"]
    repository = disposable_pg["repository"]
    with connection.cursor() as cursor:
        for device_id in range(1, 252):
            _insert_device(cursor, device_id)
            _insert_interface(
                cursor,
                device_id * 10,
                device_id,
                ipv4=f"10.50.{device_id // 250}.{(device_id - 1) % 250 + 1}",
            )
    connection.commit()

    instrumentation = repository.instrumentation
    instrumentation.fail_once = lambda statement, _params: (
        statement.lstrip().startswith("SELECT id, device_id, mac_address")
        and "FROM network_interfaces WHERE device_id = ANY(%s)" in statement
    )
    batches = list(repository.iter_topology_inventory_batches())
    assert instrumentation.interface_failed is True
    assert len(batches) == 2
    assert [row["id"] for row in batches[0][0]] == list(range(1, 251))
    assert batches[0][1] == {}
    assert [row["id"] for row in batches[1][0]] == [251]
    assert [row["id"] for row in batches[1][1][251]] == [2510]
    statements = [statement for statement, _params in instrumentation.executions]
    assert any(statement == "SAVEPOINT topology_interfaces" for statement in statements)
    assert any(statement == "ROLLBACK TO SAVEPOINT topology_interfaces" for statement in statements)
    assert any(statement == "RELEASE SAVEPOINT topology_interfaces" for statement in statements)
    _assert_pool_idle(repository)

    failed_repository = InstrumentedPostgresRepository()
    failed_repository._dsn["options"] = repository._dsn["options"]
    failed_repository.instrumentation.fail_once = lambda statement, _params: (
        statement.lstrip().startswith("SELECT * FROM devices")
    )
    with pytest.raises(psycopg2.errors.UndefinedColumn):
        list(failed_repository.iter_topology_inventory_batches())
    assert failed_repository.instrumentation.failed is True
    assert failed_repository.instrumentation.connections
    assert failed_repository.instrumentation.connections[0].closed != 0
    assert failed_repository._pool is not None
    assert not _pool_owns(failed_repository, failed_repository.instrumentation.connections[0])
    failed_repository._pool.closeall()
