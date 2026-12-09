"""Differential and bounded-retention evidence for scoped topology loading."""

from __future__ import annotations

import copy
import weakref
from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest

from otalon_api.services.topology_service import TopologyService, _normalize_mac

_oracle_spec = spec_from_file_location("topology_legacy_oracle", Path(__file__).with_name("topology_legacy_oracle.py"))
assert _oracle_spec is not None and _oracle_spec.loader is not None
_oracle_module = module_from_spec(_oracle_spec)
_oracle_spec.loader.exec_module(_oracle_module)
LegacyTopologyService = _oracle_module.LegacyTopologyService

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = datetime(2026, 1, 2, tzinfo=timezone.utc)


def _uci(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> str:
    return f"{src_mac}/{dst_mac}/0/0x0800/{src_ip}/{dst_ip}/80/443/TCP"


def _row(device_id, family, *, vendor="", device_type="", role="", description=""):
    return {
        "id": device_id,
        "vendor": vendor,
        "device_family": family,
        "device_type": device_type,
        "device_role": role,
        "description": description,
    }


def _interface(interface_id, device_id, ip="", mac=""):
    return {
        "id": interface_id,
        "device_id": device_id,
        "ipv4_address": ip,
        "mac_address": mac,
    }


class EquivalentRepository:
    """Independent legacy queries and deliberately tiny scoped streams."""

    def __init__(
        self,
        rows,
        interfaces,
        *,
        device_failure=False,
        interface_failure=False,
        candidate_failure=False,
        candidate_failure_before_rows=False,
        inventory_failure_after=None,
    ):
        self.rows = copy.deepcopy(rows)
        self.interfaces = copy.deepcopy(interfaces)
        self.device_failure = device_failure
        self.interface_failure = interface_failure
        self.candidate_failure = candidate_failure
        self.candidate_failure_before_rows = candidate_failure_before_rows
        self.inventory_failure_after = inventory_failure_after

    def query_devices(self):
        if self.device_failure:
            raise RuntimeError("synthetic legacy device query failure")

        def order(row):
            try:
                return (0, int(row.get("id")))
            except (TypeError, ValueError):
                return (1, 0)

        return copy.deepcopy(sorted(self.rows, key=order))

    def query_network_interfaces_for_devices(self, device_ids):
        if self.interface_failure:
            raise RuntimeError("synthetic legacy interface query failure")
        return {
            int(device_id): copy.deepcopy(
                sorted(self.interfaces.get(int(device_id), []), key=lambda iface: int(iface["id"]))
            )
            for device_id in device_ids
        }

    def _inventory_batches(self):
        rows = self.query_devices()
        for offset in range(0, len(rows), 2):
            batch = rows[offset : offset + 2]
            ids = []
            for row in batch:
                try:
                    ids.append(int(row.get("id")))
                except (TypeError, ValueError):
                    pass
            inventory_interfaces = (
                {device_id: [] for device_id in ids}
                if self.interface_failure
                else {
                    device_id: copy.deepcopy(
                        sorted(self.interfaces.get(device_id, []), key=lambda iface: int(iface["id"]))
                    )
                    for device_id in ids
                }
            )
            yield batch, inventory_interfaces
            if self.inventory_failure_after is not None and offset + 2 >= self.inventory_failure_after:
                raise RuntimeError("synthetic inventory stream failure")

    def iter_topology_inventory_batches(self):
        yield from self._inventory_batches()

    def iter_topology_candidate_devices(self, ips, macs, *, narrow_projection=False):
        if self.candidate_failure_before_rows:
            raise RuntimeError("synthetic candidate device query failure")
        if self.candidate_failure:
            partial_interfaces = []
            if ips:
                partial_interfaces.append(_interface(1, 2, sorted(ips)[0], ""))
            elif macs:
                partial_interfaces.append(_interface(1, 2, "", sorted(macs)[0]))
            yield [_row(2, "partial candidate")], {2: partial_interfaces}
            raise RuntimeError("synthetic candidate stream failure")
        ip_keys, mac_keys = set(ips), set(macs)
        if not ip_keys and not mac_keys:
            return
        rows = self.query_devices()
        matches = []
        for row in rows:
            try:
                device_id = int(row.get("id"))
            except (TypeError, ValueError):
                continue
            if any(
                str(iface.get("ipv4_address") or "").strip() in ip_keys
                or _normalize_mac(str(iface.get("mac_address") or "")) in mac_keys
                for iface in self.interfaces.get(device_id, [])
            ):
                matches.append((row, device_id))
        for offset in range(0, len(matches), 2):
            batch = matches[offset : offset + 2]
            ids = [device_id for _row_value, device_id in batch]
            if self.interface_failure:
                yield [copy.deepcopy(row) for row, _device_id in batch], {device_id: [] for device_id in ids}
            else:
                yield (
                    [copy.deepcopy(row) for row, _device_id in batch],
                    {
                        device_id: copy.deepcopy(
                            sorted(self.interfaces.get(device_id, []), key=lambda iface: int(iface["id"]))
                        )
                        for device_id in ids
                    },
                )


def _service(service_type, repository, monkeypatch, ucis, anomalies, *, override_store=None):
    service = service_type(repository, None, None, override_store=override_store)
    uci_snapshot = copy.deepcopy(ucis)
    anomaly_snapshot = copy.deepcopy(anomalies)
    monkeypatch.setattr(service, "_list_ucis_between", lambda *_args: copy.deepcopy(uci_snapshot))
    monkeypatch.setattr(service, "_load_anomaly_sets", lambda *_args: copy.deepcopy(anomaly_snapshot))
    return service


def _graphs(
    monkeypatch,
    rows,
    interfaces,
    ucis,
    anomalies,
    *,
    device_failure=False,
    interface_failure=False,
    candidate_failure=False,
    inventory_failure_after=None,
    node_limit=100,
    include_anomalies=True,
    show_unresolved=True,
):
    old_repo = EquivalentRepository(
        rows, interfaces, device_failure=device_failure, interface_failure=interface_failure
    )
    new_repo = EquivalentRepository(
        rows,
        interfaces,
        device_failure=device_failure,
        interface_failure=interface_failure,
        candidate_failure=candidate_failure,
        inventory_failure_after=inventory_failure_after,
    )
    old = _service(LegacyTopologyService, old_repo, monkeypatch, ucis, anomalies)
    new = _service(TopologyService, new_repo, monkeypatch, ucis, anomalies)
    old_graph = old.build_graph(
        START,
        STOP,
        node_limit=node_limit,
        include_anomalies=include_anomalies,
        show_unresolved=show_unresolved,
    )
    new_graph = new.build_graph(
        START,
        STOP,
        node_limit=node_limit,
        include_anomalies=include_anomalies,
        show_unresolved=show_unresolved,
    )
    assert new_graph == old_graph
    return old_graph


BASE_ROWS = [
    _row(2, "ALPHA", vendor="North", description="numeric two"),
    _row(10, "alpha", vendor="South", description="numeric ten"),
    _row(12, "Zulu", vendor="West", description="numeric twelve"),
    _row(15, "Secondary only"),
    _row(None, "missing id"),
    _row("not-an-integer", "invalid id"),
]
BASE_INTERFACES = {
    2: [
        _interface(20, 2, "192.0.2.2", ""),
        _interface(21, 2, "203.0.113.2", "02-BB-CC-DD-EE-02"),
    ],
    10: [_interface(100, 10, "192.0.2.10", "02:11:22:33:44:10")],
    12: [_interface(120, 12, "198.51.100.12", "02:11:22:33:44:12")],
    15: [
        _interface(150, 15, "198.51.100.15", "02:11:22:33:44:15"),
        _interface(151, 15, "198.51.100.16", "02:11:22:33:44:ee"),
    ],
}


@pytest.mark.parametrize(
    ("case", "ucis", "node_limit", "include_anomalies", "show_unresolved", "expected_ids"),
    [
        ("empty UCI and numeric fallback", [], 20, True, False, {"2", "10", "12", "15"}),
        (
            "resolved and unresolved with IP priority over MAC",
            [
                _uci("02:11:22:33:44:10", "02:00:00:00:00:aa", "192.0.2.2", "203.0.113.90"),
                _uci("02-BB-CC-DD-EE-02", "02:11:22:33:44:12", "203.0.113.2", "198.51.100.12"),
            ],
            20,
            True,
            True,
            {"2", "12", "unresolved:203.0.113.90"},
        ),
        (
            "secondary-only MAC stays unresolved",
            [_uci("02:11:22:33:44:ee", "02:00:00:00:00:aa", "", "198.51.100.99")],
            20,
            False,
            True,
            {
                "2",
                "10",
                "12",
                "15",
                "unresolved:02:11:22:33:44:ee",
                "unresolved:198.51.100.99",
            },
        ),
        (
            "zero inventory and all unresolved",
            [_uci("02:00:00:00:00:01", "02:00:00:00:00:02", "192.0.2.90", "198.51.100.90")],
            20,
            False,
            True,
            {"unresolved:192.0.2.90", "unresolved:198.51.100.90"},
        ),
    ],
)
def test_full_graph_matches_legacy_for_scoped_and_fallback_cases(
    monkeypatch, case, ucis, node_limit, include_anomalies, show_unresolved, expected_ids
):
    rows = (
        []
        if case == "zero inventory and all unresolved"
        else (
            [
                _row(2, "ALPHA"),
                _row(10, "alpha"),
                _row(12, "Zulu"),
                _row(15, "Secondary only"),
            ]
            if case == "secondary-only MAC stays unresolved"
            else BASE_ROWS
        )
    )
    interfaces = {} if not rows else BASE_INTERFACES
    anomaly_data = ({12: True}, ["*/02:00:00:00:00:aa/0/0x0800/*/*/*/*/TCP"])
    graph = _graphs(
        monkeypatch,
        rows,
        interfaces,
        ucis,
        anomaly_data,
        node_limit=node_limit,
        include_anomalies=include_anomalies,
        show_unresolved=show_unresolved,
    )
    assert {node["id"] for node in graph["nodes"]} == expected_ids
    if case == "resolved and unresolved with IP priority over MAC":
        assert ("2", "unresolved:203.0.113.90") == next(
            (edge["source"], edge["target"]) for edge in graph["edges"] if edge["target"] == "unresolved:203.0.113.90"
        )
        assert graph["nodes"][[node["id"] for node in graph["nodes"]].index("12")]["isAnomaly"]
        device_two = next(node for node in graph["nodes"] if node["id"] == "2")
        assert device_two["meta"]["ip4"] == ["192.0.2.2", "203.0.113.2"]
        assert device_two["meta"]["mac"] == "02:bb:cc:dd:ee:02"


@pytest.mark.parametrize(
    ("node_limit", "expected_ids", "truncated"),
    [
        (0, set(), True),
        (1, {"2"}, True),
        (2, {"2", "10"}, True),
        (8, {"2", "10", "12", "15"}, False),
    ],
)
def test_fallback_limits_match_legacy_casefold_ties_and_numeric_ordinals(
    monkeypatch, node_limit, expected_ids, truncated
):
    graph = _graphs(
        monkeypatch,
        BASE_ROWS,
        BASE_INTERFACES,
        [],
        ({}, []),
        node_limit=node_limit,
        include_anomalies=True,
        show_unresolved=False,
    )
    assert {node["id"] for node in graph["nodes"]} == expected_ids
    assert graph["meta"]["truncated"] is truncated
    if node_limit == 2:
        assert [node["id"] for node in graph["nodes"]] == ["2", "10"]


def test_duplicate_ip_and_primary_mac_choose_later_numeric_candidate(monkeypatch):
    shared_ip = "192.0.2.22"
    shared_mac = "02:11:22:33:44:22"
    rows = [_row(2, "two"), _row(10, "ten"), _row(12, "twelve")]
    interfaces = {device_id: [_interface(device_id, device_id, shared_ip, shared_mac)] for device_id in (2, 10, 12)}
    ucis = [_uci(shared_mac, "02:00:00:00:00:aa", shared_ip, "198.51.100.200")]
    graph = _graphs(monkeypatch, rows, interfaces, ucis, ({}, []))
    assert "12" in {node["id"] for node in graph["nodes"]}
    assert "2" not in {node["id"] for node in graph["nodes"]}
    assert "10" not in {node["id"] for node in graph["nodes"]}


def test_mixed_resolved_graph_can_hide_unresolved_nodes(monkeypatch):
    uci = _uci("02:11:22:33:44:10", "02:00:00:00:00:aa", "192.0.2.10", "203.0.113.201")
    graph = _graphs(
        monkeypatch,
        BASE_ROWS,
        BASE_INTERFACES,
        [uci],
        ({}, []),
        include_anomalies=False,
        show_unresolved=False,
    )
    assert {node["id"] for node in graph["nodes"]} == {"10"}
    assert graph["edges"] == []


def test_anomaly_wildcard_future_node_anomaly_and_override_store_are_inert(monkeypatch):
    uci = _uci("02:11:22:33:44:12", "02:00:00:00:00:aa", "198.51.100.12", "192.0.2.200")
    anomalies = ({12: True}, ["02:11:22:33:44:12/*/0/0x0800/*/*/*/*/TCP"])
    repository = EquivalentRepository(BASE_ROWS, BASE_INTERFACES)
    default_service = _service(TopologyService, repository, monkeypatch, [uci], anomalies)
    override_service = _service(
        TopologyService,
        EquivalentRepository(BASE_ROWS, BASE_INTERFACES),
        monkeypatch,
        [uci],
        anomalies,
        override_store={"12": "not applied by build_graph"},
    )
    assert override_service.build_graph(START, STOP) == default_service.build_graph(START, STOP)
    graph = override_service.build_graph(START, STOP)
    assert next(edge for edge in graph["edges"] if edge["source"] == "12")["isAnomaly"] is True
    assert next(node for node in graph["nodes"] if node["id"] == "12")["isAnomaly"] is True


def test_failures_match_genuinely_failing_legacy_queries(monkeypatch):
    ucis = [_uci("02:00:00:00:00:01", "02:00:00:00:00:02", "192.0.2.30", "198.51.100.30")]
    old_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, device_failure=True)
    new_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, candidate_failure=True)
    old = _service(LegacyTopologyService, old_repo, monkeypatch, ucis, ({}, []))
    new = _service(TopologyService, new_repo, monkeypatch, ucis, ({}, []))
    assert new.build_graph(START, STOP) == old.build_graph(START, STOP)

    new_local_failure_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, candidate_failure_before_rows=True)
    old_local_failure_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, device_failure=True)
    new_local_failure = _service(TopologyService, new_local_failure_repo, monkeypatch, ucis, ({}, []))
    old_local_failure = _service(LegacyTopologyService, old_local_failure_repo, monkeypatch, ucis, ({}, []))
    assert new_local_failure.build_graph(START, STOP) == old_local_failure.build_graph(START, STOP)

    old_interface_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, interface_failure=True)
    new_interface_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, interface_failure=True)
    interface_graph = _graphs(monkeypatch, BASE_ROWS, BASE_INTERFACES, ucis, ({}, []), interface_failure=True)
    assert len(interface_graph["nodes"]) == 6
    old_interface = LegacyTopologyService(old_interface_repo, None, None)
    old_nodes, old_ips, old_macs = old_interface._load_stations()
    new_interface = TopologyService(new_interface_repo, None, None)
    new_nodes, eligible_count = new_interface._load_topology_inventory_top_k({}, {}, {}, [], 20, False)
    assert old_ips == old_macs == {}
    assert eligible_count == len(old_nodes) == 4
    assert {node["id"]: node for node in new_nodes} == old_nodes
    assert all(node["meta"]["ip4"] == [] and node["meta"]["mac"] == "" for node in new_nodes)

    old_inventory_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, device_failure=True)
    new_inventory_repo = EquivalentRepository(BASE_ROWS, BASE_INTERFACES, inventory_failure_after=2)
    old_inventory = _service(LegacyTopologyService, old_inventory_repo, monkeypatch, [], ({}, []))
    new_inventory = _service(TopologyService, new_inventory_repo, monkeypatch, [], ({}, []))
    assert new_inventory.build_graph(START, STOP) == old_inventory.build_graph(START, STOP)


class _TrackedPayload(dict):
    pass


class _PayloadLifetime:
    def __init__(self):
        self.live = 0
        self.peak = 0

    def wrap(self, projected):
        sid, payload, ips, mac = projected
        tracked = _TrackedPayload(payload)
        self.live += 1
        self.peak = max(self.peak, self.live)
        weakref.finalize(tracked, self._released)
        return sid, tracked, ips, mac

    def _released(self):
        self.live -= 1


def _track_projection(service, lifetime, monkeypatch):
    original = service._project_topology_device

    def tracked(row, interfaces):
        result = original(row, interfaces)
        return lifetime.wrap(result) if result is not None else None

    monkeypatch.setattr(service, "_project_topology_device", tracked)


def test_hundred_thousand_candidates_retain_only_endpoint_winners(monkeypatch):
    ip_key = "192.0.2.250"
    mac_key = "02:11:22:33:44:fa"
    visited = 0
    largest_batch = 0

    class CandidateStream:
        def iter_topology_candidate_devices(self, ips, macs):
            assert ips == [ip_key]
            assert macs == [mac_key]
            nonlocal visited
            for start in range(1, 100001, 250):
                rows = []
                interfaces = {}
                for device_id in range(start, min(start + 250, 100001)):
                    visited += 1
                    rows.append(_row(device_id, f"candidate-{device_id:06d}"))
                    interfaces[device_id] = [_interface(device_id, device_id, ip_key, mac_key)]
                nonlocal largest_batch
                largest_batch = max(largest_batch, len(rows))
                yield rows, interfaces

    service = TopologyService(CandidateStream(), None, None)
    lifetime = _PayloadLifetime()
    _track_projection(service, lifetime, monkeypatch)
    node_map, ip_index, mac_index, failed = service._load_topology_candidates({ip_key}, {mac_key})
    assert failed is False
    assert visited == 100000
    assert largest_batch <= 250
    assert ip_index == {ip_key: 100000}
    assert mac_index == {mac_key: 100000}
    assert set(node_map) == {"100000"}
    assert node_map["100000"]["meta"]["name"] == "candidate-100000"
    assert len(node_map) <= 2
    assert lifetime.peak <= 250 + 2


def test_hundred_thousand_fallback_rows_retain_bounded_top_k(monkeypatch):
    visited = 0
    largest_batch = 0

    class InventoryStream:
        def iter_topology_inventory_batches(self):
            nonlocal visited
            for start in range(1, 100001, 250):
                rows = []
                interfaces = {}
                for device_id in range(start, min(start + 250, 100001)):
                    visited += 1
                    rows.append(_row(device_id, f"Device {device_id:06d}"))
                    interfaces[device_id] = []
                nonlocal largest_batch
                largest_batch = max(largest_batch, len(rows))
                yield rows, interfaces

    service = TopologyService(InventoryStream(), None, None)
    lifetime = _PayloadLifetime()
    _track_projection(service, lifetime, monkeypatch)
    nodes, eligible_count = service._load_topology_inventory_top_k({}, {}, {}, [], 17, False)
    assert visited == 100000
    assert largest_batch <= 250
    assert eligible_count == 100000
    assert [node["id"] for node in nodes] == [str(value) for value in range(1, 18)]
    assert [node["label"] for node in nodes] == [f"Device {value:06d}" for value in range(1, 18)]
    assert len(nodes) == 17
    assert lifetime.peak <= 250 + 17 + 8
