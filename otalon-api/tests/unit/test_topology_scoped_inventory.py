"""Focused regressions for bounded topology inventory resolution."""

from datetime import datetime, timezone

from otalon_api.services.topology_service import TopologyService

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = datetime(2026, 1, 2, tzinfo=timezone.utc)


def _uci(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> str:
    return f"{src_mac}/{dst_mac}/0/0x0800/{src_ip}/{dst_ip}/80/443/TCP"


def _service(repository, monkeypatch, ucis):
    service = TopologyService(repository, None, None)
    monkeypatch.setattr(service, "_list_ucis_between", lambda *_args: ucis)
    monkeypatch.setattr(service, "_load_anomaly_sets", lambda *_args: ({}, []))
    return service


def _projected_row(device_id, family):
    return {"id": device_id, "device_family": family}


def test_graph_resolves_only_endpoint_candidates_and_uses_numeric_winners(monkeypatch):
    """Scoped candidates preserve IP priority, primary-MAC winners, and secondary-MAC rejection."""
    primary_mac = "00:11:22:33:44:55"
    shared_ip = "192.0.2.10"
    secondary_mac = "00:11:22:33:44:aa"
    ucis = [
        _uci(primary_mac, secondary_mac, shared_ip, "198.51.100.3"),
        _uci("00-11-22-33-44-55", "00:11:22:33:44:66", "203.0.113.15", "203.0.113.11"),
    ]

    class RecordingRepository:
        def __init__(self):
            self.candidate_keys = None
            self.unscoped_called = False

        def iter_topology_candidate_devices(self, ips, macs, *, narrow_projection=False):
            self.candidate_keys = (set(ips), set(macs))
            rows = [
                _projected_row(1, "first ip winner"),
                _projected_row(2, "later ip winner"),
                _projected_row(3, "mac winner"),
                _projected_row(4, "secondary-only candidate"),
            ]
            interfaces = {
                1: [{"id": 1, "ipv4_address": shared_ip, "mac_address": primary_mac}],
                2: [{"id": 2, "ipv4_address": shared_ip, "mac_address": "00:11:22:33:44:66"}],
                3: [{"id": 3, "ipv4_address": "203.0.113.10", "mac_address": primary_mac}],
                4: [
                    {"id": 4, "ipv4_address": "203.0.113.12", "mac_address": "00:11:22:33:44:77"},
                    {"id": 5, "ipv4_address": "203.0.113.13", "mac_address": secondary_mac},
                ],
            }
            return iter([(rows, interfaces)])

        def iter_topology_inventory_batches(self):
            return iter(())

        def query_devices(self):
            self.unscoped_called = True
            raise AssertionError("graph resolution must not load the full inventory")

    repository = RecordingRepository()
    service = _service(repository, monkeypatch, ucis)

    graph = service.build_graph(START, STOP, show_unresolved=True)

    assert repository.candidate_keys == (
        {shared_ip, "198.51.100.3", "203.0.113.15", "203.0.113.11"},
        {primary_mac, secondary_mac, "00:11:22:33:44:66"},
    )
    assert repository.unscoped_called is False
    edges = {(edge["source"], edge["target"]) for edge in graph["edges"]}
    assert ("2", "unresolved:198.51.100.3") in edges
    assert ("3", "2") in edges
    assert ("unresolved:203.0.113.12", "unresolved:203.0.113.11") not in edges
    assert "4" not in {node["id"] for node in graph["nodes"]}


def test_empty_uci_fallback_keeps_python_label_ties_and_counts(monkeypatch):
    rows = [
        _projected_row(1, "ALPHA"),
        _projected_row(2, "alpha"),
        _projected_row(3, "Zulu"),
    ]

    class InventoryRepository:
        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            return iter(())

        def iter_topology_inventory_batches(self):
            yield rows, {1: [], 2: [], 3: []}

    repository = InventoryRepository()
    empty_service = _service(repository, monkeypatch, [])
    empty_graph = empty_service.build_graph(START, STOP, node_limit=2, show_unresolved=False)
    assert [node["id"] for node in empty_graph["nodes"]] == ["1", "2"]
    assert empty_graph["meta"] == {"node_count": 2, "edge_count": 0, "truncated": True}


def test_all_unresolved_fallback_clips_edges_and_honors_visibility(monkeypatch):
    rows = [_projected_row(1, "ALPHA"), _projected_row(2, "alpha"), _projected_row(3, "Zulu")]

    class InventoryRepository:
        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            return iter(())

        def iter_topology_inventory_batches(self):
            yield rows, {1: [], 2: [], 3: []}

    unresolved_service = _service(
        InventoryRepository(),
        monkeypatch,
        [_uci("00:00:00:00:00:01", "00:00:00:00:00:02", "192.0.2.9", "198.51.100.9")],
    )
    unresolved_graph = unresolved_service.build_graph(START, STOP, node_limit=1, show_unresolved=True)
    assert [node["id"] for node in unresolved_graph["nodes"]] == ["unresolved:192.0.2.9"]
    assert unresolved_graph["edges"] == []
    assert unresolved_graph["meta"] == {"node_count": 1, "edge_count": 0, "truncated": True}
    hidden_graph = unresolved_service.build_graph(START, STOP, node_limit=1, show_unresolved=False)
    assert [node["id"] for node in hidden_graph["nodes"]] == ["1"]
    assert hidden_graph["edges"] == []
    assert hidden_graph["meta"] == {"node_count": 1, "edge_count": 0, "truncated": True}


def test_empty_inventory_fallback_returns_empty_graph(monkeypatch):
    class EmptyRepository:
        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            return iter(())

        def iter_topology_inventory_batches(self):
            return iter(())

    graph = _service(EmptyRepository(), monkeypatch, []).build_graph(START, STOP)
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert graph["meta"] == {"node_count": 0, "edge_count": 0, "truncated": False}


def test_device_failure_preserves_unresolved_graph_and_interface_failure_keeps_device(monkeypatch):
    uci = _uci("00:00:00:00:00:01", "00:00:00:00:00:02", "192.0.2.20", "198.51.100.20")

    class FailedRepository:
        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            yield [_projected_row(9, "Partial candidate")], {9: []}
            raise RuntimeError("device query unavailable")

        def iter_topology_inventory_batches(self):
            raise RuntimeError("device query unavailable")

    failed_graph = _service(FailedRepository(), monkeypatch, [uci]).build_graph(START, STOP)
    assert {node["id"] for node in failed_graph["nodes"]} == {
        "unresolved:192.0.2.20",
        "unresolved:198.51.100.20",
    }
    assert len(failed_graph["edges"]) == 1
    assert "9" not in {node["id"] for node in failed_graph["nodes"]}

    class InterfaceFailureRepository:
        interface_query_attempted = False

        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            return iter(())

        def iter_topology_inventory_batches(self):
            self.interface_query_attempted = True
            try:
                raise RuntimeError("interface query unavailable")
            except RuntimeError:
                yield [_projected_row(8, "Fallback family")], {8: []}

    interface_repository = InterfaceFailureRepository()
    inventory_graph = _service(interface_repository, monkeypatch, []).build_graph(START, STOP, show_unresolved=False)
    assert interface_repository.interface_query_attempted is True
    assert inventory_graph["nodes"][0]["label"] == "Fallback family"
    assert inventory_graph["nodes"][0]["meta"]["ip4"] == []
    assert inventory_graph["nodes"][0]["meta"]["mac"] == ""


def test_midstream_fallback_failure_discards_partial_inventory(monkeypatch):
    uci = _uci("00:00:00:00:00:01", "00:00:00:00:00:02", "192.0.2.30", "198.51.100.30")

    class FailingInventoryRepository:
        def iter_topology_candidate_devices(self, _ips, _macs, *, narrow_projection=False):
            return iter(())

        def iter_topology_inventory_batches(self):
            yield [_projected_row(1, "Partial device")], {1: []}
            raise RuntimeError("inventory cursor interrupted")

    graph = _service(FailingInventoryRepository(), monkeypatch, [uci]).build_graph(START, STOP)
    ids = {node["id"] for node in graph["nodes"]}
    assert "1" not in ids
    assert ids == {"unresolved:192.0.2.30", "unresolved:198.51.100.30"}
    assert len(graph["edges"]) == 1


def _candidate_row(device_id, family, ips, mac):
    sid = int(device_id)
    row = {"id": device_id, "device_family": family}
    interfaces = [{"id": sid, "ipv4_address": ip, "mac_address": mac} for ip in ips]
    return row, interfaces


def _stream_batches(specs):
    batches = []
    for batch_specs in specs:
        rows, interfaces_by_id = [], {}
        for device_id, family, ips, mac in batch_specs:
            row, interfaces = _candidate_row(device_id, family, ips, mac)
            rows.append(row)
            interfaces_by_id[int(device_id)] = interfaces
        batches.append((rows, interfaces_by_id))
    return batches


def test_candidate_winner_ownership_handles_out_of_order_duplicate_and_partial_loss():
    """Numeric winners replace owners incrementally and retain devices that still own another key."""
    ip_a, ip_b = "192.0.2.1", "192.0.2.2"
    mac_m, mac_other = "00:11:22:33:44:01", "00:11:22:33:44:02"
    ten_row = ("10", "ten", [ip_a, ip_b], mac_other)
    twelve_row = ("12", "twelve", [ip_b], mac_other)
    batches = _stream_batches(
        [
            [("2", "two", [ip_a], mac_m), ten_row],
            [ten_row, ("9", "nine", [ip_a], mac_m)],
            [twelve_row],
            [twelve_row, ("11", "eleven", [ip_a], mac_other)],
        ]
    )
    seen = {}

    class StreamRepository:
        def iter_topology_candidate_devices(self, ips, macs):
            seen["keys"] = (ips, macs)
            return iter(batches)

    service = TopologyService(StreamRepository(), None, None)
    node_map, ip_index, mac_index, failed = service._load_topology_candidates({ip_a, ip_b}, {mac_m})

    assert failed is False
    assert seen["keys"] == ([ip_a, ip_b], [mac_m])
    assert ip_index == {ip_a: 11, ip_b: 12}
    assert mac_index == {mac_m: 9}
    assert set(node_map) == {"9", "11", "12"}
    for device_id, family, ips, mac in (
        ("9", "nine", [ip_a], mac_m),
        ("11", "eleven", [ip_a], mac_other),
        ("12", "twelve", [ip_b], mac_other),
    ):
        row, interfaces = _candidate_row(device_id, family, ips, mac)
        assert node_map[device_id] == service._project_topology_device(row, interfaces)[1]


def test_candidate_former_winner_retained_while_owning_another_key():
    ip_a, ip_b = "192.0.2.1", "192.0.2.2"
    batches = _stream_batches(
        [
            [("5", "five", [ip_a, ip_b], "00:11:22:33:44:09")],
            [("6", "six", [ip_a], "00:11:22:33:44:08")],
        ]
    )

    class StreamRepository:
        def iter_topology_candidate_devices(self, _ips, _macs):
            return iter(batches)

    service = TopologyService(StreamRepository(), None, None)
    node_map, ip_index, mac_index, failed = service._load_topology_candidates({ip_a, ip_b}, set())

    assert failed is False
    assert ip_index == {ip_a: 6, ip_b: 5}
    assert mac_index == {}
    assert set(node_map) == {"5", "6"}


def test_candidate_loader_has_no_per_row_global_index_or_map_traversal():
    """Operation-sensitive source check: the old winner-set rebuild and map filter must not return."""
    import ast
    import inspect
    import textwrap

    source = textwrap.dedent(inspect.getsource(TopologyService._load_topology_candidates))
    tree = ast.parse(source)
    comprehensions = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    assert not [node for node in ast.walk(tree) if isinstance(node, comprehensions)]
    forbidden_methods = {"values", "items", "keys"}
    forbidden_calls = {"set", "list", "dict", "frozenset", "tuple"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                assert func.attr not in forbidden_methods
            if isinstance(func, ast.Name):
                assert func.id not in forbidden_calls
