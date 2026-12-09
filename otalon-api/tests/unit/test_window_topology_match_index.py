"""Tests for topology anomaly pattern candidate indexing."""

from __future__ import annotations

from copy import deepcopy

import pytest

import otalon_api.services.topology_service as topology_service
from otalon_api.domain.topology.uci import match_uci_pattern
from otalon_api.services.topology_service import TopologyService


def _uci(fields: list[str]) -> str:
    assert len(fields) == 9
    return "/".join(fields)


def _edge(ucis: list[str], source: str = "1", target: str = "2") -> dict[str, object]:
    return {
        "source": source,
        "target": target,
        "ucis": set(ucis),
        "is_anomaly": False,
    }


def _original_all_pairs_oracle(
    node_map: dict[str, dict[str, object]],
    unresolved_nodes: dict[str, dict[str, object]],
    edges: dict[tuple[str, str], dict[str, object]],
    node_anoms: dict[int, bool],
    edge_patterns: list[str],
) -> None:
    """Reproduce the pre-index all-patterns-by-all-UCIs matcher."""
    for sid, payload in node_map.items():
        try:
            if node_anoms.get(int(sid), False):
                payload["isAnomaly"] = True
        except (ValueError, TypeError):
            pass

    for payload in unresolved_nodes.values():
        payload["isAnomaly"] = False

    anomalous_endpoints: set[str] = set()
    unique_patterns = tuple(dict.fromkeys(edge_patterns or []))
    for key, payload in edges.items():
        has = False
        ucis = list(payload.get("ucis", []))
        for pattern in unique_patterns:
            for uci in ucis:
                if match_uci_pattern(str(pattern), str(uci)):
                    has = True
                    break
            if has:
                break
        payload["is_anomaly"] = bool(has)
        if has:
            anomalous_endpoints.update(map(str, key))

    for sid, payload in node_map.items():
        if str(sid) in anomalous_endpoints:
            payload["isAnomaly"] = True
    for node_key, payload in unresolved_nodes.items():
        if str(node_key) in anomalous_endpoints:
            payload["isAnomaly"] = True


def _graph_state(
    node_map: dict[str, dict[str, object]],
    unresolved_nodes: dict[str, dict[str, object]],
    edges: dict[tuple[str, str], dict[str, object]],
) -> tuple[dict[str, bool], dict[str, bool], dict[tuple[str, str], bool]]:
    return (
        {key: bool(payload.get("isAnomaly")) for key, payload in node_map.items()},
        {key: bool(payload.get("isAnomaly")) for key, payload in unresolved_nodes.items()},
        {key: bool(payload.get("is_anomaly")) for key, payload in edges.items()},
    )


def test_mark_anomalies_matches_original_all_pairs_oracle() -> None:
    complete = ["aa:aa", "bb:bb", "7", "6", "10.0.0.1", "10.0.0.2", "1200", "502", "TCP"]
    tail = ["cc:cc", "dd:dd", "0", "17", "10.0.0.3", "10.0.0.4", "1", "2", "PROTO/TAIL"]
    short = "ee:ee/ff:ff/9/6/10.0.0.5/10.0.0.6"
    reverse = [
        complete[1],
        complete[0],
        *complete[2:4],
        complete[5],
        complete[4],
        complete[7],
        complete[6],
        complete[8],
    ]
    patterns = [
        _uci(complete),
        _uci([*complete[:6], "*", "*", complete[8]]),
        _uci(["*", *complete[1:]]),
        _uci(reverse),
        _uci(tail),
        short,
        _uci(complete),
    ]
    nodes = {
        "1": {"isAnomaly": False},
        "2": {"isAnomaly": False},
        "3": {"isAnomaly": False},
        "4": {"isAnomaly": False},
        "invalid-id": {"isAnomaly": False},
    }
    unresolved = {
        "unresolved:10.0.0.5": {"isAnomaly": False},
        "unresolved:10.0.0.6": {"isAnomaly": False},
        "unresolved:unmatched": {"isAnomaly": True},
    }
    edges = {
        ("1", "2"): _edge([_uci(complete), _uci([*complete[:6], "1201", "503", "UDP"])]),
        ("3", "4"): _edge([_uci(tail)]),
        ("unresolved:10.0.0.5", "unresolved:10.0.0.6"): _edge([short]),
        ("unresolved:unmatched", "4"): _edge(["no/matching/uci"]),
    }
    node_anoms = {4: True}

    expected_nodes = deepcopy(nodes)
    expected_unresolved = deepcopy(unresolved)
    expected_edges = deepcopy(edges)
    _original_all_pairs_oracle(expected_nodes, expected_unresolved, expected_edges, node_anoms, patterns)

    TopologyService._mark_anomalies(nodes, unresolved, edges, node_anoms, patterns)

    assert _graph_state(nodes, unresolved, edges) == _graph_state(expected_nodes, expected_unresolved, expected_edges)
    assert edges[("1", "2")]["is_anomaly"] is True
    assert edges[("3", "4")]["is_anomaly"] is True
    assert edges[("unresolved:10.0.0.5", "unresolved:10.0.0.6")]["is_anomaly"] is True
    assert edges[("unresolved:unmatched", "4")]["is_anomaly"] is False
    assert nodes["1"]["isAnomaly"] is True
    assert nodes["2"]["isAnomaly"] is True
    assert nodes["4"]["isAnomaly"] is True
    assert unresolved["unresolved:10.0.0.5"]["isAnomaly"] is True
    assert unresolved["unresolved:10.0.0.6"]["isAnomaly"] is True
    assert unresolved["unresolved:unmatched"]["isAnomaly"] is False


@pytest.mark.parametrize("field_index", range(9))
def test_matcher_wildcard_matches_any_uci_field(field_index: int) -> None:
    concrete = ["a", "b", "vlan", "ip-proto", "src-ip", "dst-ip", "src-port", "dst-port", "protocol"]
    pattern = list(concrete)
    pattern[field_index] = "*"

    assert match_uci_pattern(_uci(pattern), _uci(concrete)) is True


def test_matcher_does_not_invent_reverse_match() -> None:
    concrete = ["a", "b", "vlan", "ip-proto", "src-ip", "dst-ip", "src-port", "dst-port", "protocol"]
    reversed_pattern = [
        concrete[1],
        concrete[0],
        concrete[2],
        concrete[3],
        concrete[5],
        concrete[4],
        concrete[7],
        concrete[6],
        concrete[8],
    ]

    assert match_uci_pattern(_uci(reversed_pattern), _uci(concrete)) is False


def test_matcher_preserves_case_and_ipv6_field_text() -> None:
    concrete = _uci(["a", "b", "v", "6", "2001:DB8::1", "2001:db8::2", "1", "2", "TCP"])
    changed_case = _uci(["a", "b", "v", "6", "2001:db8::1", "2001:db8::2", "1", "2", "TCP"])
    changed_protocol_case = _uci(["a", "b", "v", "6", "2001:DB8::1", "2001:db8::2", "1", "2", "tcp"])

    assert match_uci_pattern(concrete, concrete) is True
    assert match_uci_pattern(changed_case, concrete) is False
    assert match_uci_pattern(changed_protocol_case, concrete) is False


def test_matcher_preserves_slash_tail_and_missing_field_padding() -> None:
    slash_tail = "a/b/vlan/ip-proto/src/dst/src-port/dst-port/proto/extra/tail"
    short = "a/b/vlan/ip-proto/src/dst"

    assert match_uci_pattern(slash_tail, slash_tail) is True
    assert match_uci_pattern(short, short) is True


def test_index_matches_full_pattern_against_padded_short_uci() -> None:
    short_fields = ["ee:ee", "ff:ff", "9", "6", "10.0.0.5", "10.0.0.6"]
    short_uci = "/".join(short_fields)
    padded_wildcard_pattern = _uci([*short_fields, "*", "*", "*"])
    edges = {("unresolved:src", "unresolved:dst"): _edge([short_uci], "unresolved:src", "unresolved:dst")}

    TopologyService._mark_anomalies({}, {}, edges, {}, [padded_wildcard_pattern])

    assert edges[("unresolved:src", "unresolved:dst")]["is_anomaly"] is True


def test_wildcard_only_pattern_uses_fallback_and_matches() -> None:
    any_pattern = _uci(["*"] * 9)
    concrete = _uci(["a", "b", "v", "6", "src", "dst", "1", "2", "tcp"])
    edges = {("1", "2"): _edge([concrete])}

    TopologyService._mark_anomalies({}, {}, edges, {}, [any_pattern])

    assert edges[("1", "2")]["is_anomaly"] is True


def test_mark_anomalies_deduplicates_patterns_and_handles_no_patterns(monkeypatch: pytest.MonkeyPatch) -> None:
    concrete = _uci(["a", "b", "v", "6", "src", "dst", "1", "2", "tcp"])
    real_matcher = topology_service.match_uci_pattern
    calls = 0

    def counting_matcher(pattern: str, uci: str) -> bool:
        nonlocal calls
        calls += 1
        return real_matcher(pattern, uci)

    monkeypatch.setattr(topology_service, "match_uci_pattern", counting_matcher)
    nodes: dict[str, dict[str, object]] = {}
    unresolved: dict[str, dict[str, object]] = {}
    edges = {("1", "2"): _edge([concrete])}
    TopologyService._mark_anomalies(nodes, unresolved, edges, {}, [concrete, concrete])

    assert calls == 1
    assert edges[("1", "2")]["is_anomaly"] is True

    empty_edges = {("1", "2"): _edge([concrete])}
    TopologyService._mark_anomalies({}, {}, empty_edges, {}, [])
    assert empty_edges[("1", "2")]["is_anomaly"] is False


def test_malformed_pattern_keeps_full_scan_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def rejecting_matcher(pattern: str, uci: str) -> bool:
        calls.append((pattern, uci))
        return False

    monkeypatch.setattr(topology_service, "match_uci_pattern", rejecting_matcher)
    ucis = [f"uci-{index}" for index in range(4)]
    edges = {("1", "2"): _edge(ucis)}

    TopologyService._mark_anomalies({}, {}, edges, {}, ["pattern-a"])

    assert len(calls) == 4
    assert {pattern for pattern, _uci_value in calls} == {"pattern-a"}
    assert edges[("1", "2")]["is_anomaly"] is False


def test_candidate_index_avoids_full_cartesian_matcher_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    edge_count = 200
    ucis_per_edge = 5
    patterns = [
        _uci(
            [
                f"{'mac' if index < edge_count // 4 else 'alarm-mac'}-{index:03}",
                "*",
                "*",
                "*",
                "*",
                "*",
                "*",
                "*",
                "*",
            ]
        )
        for index in range(edge_count // 2)
    ]
    edges: dict[tuple[str, str], dict[str, object]] = {}
    node_map: dict[str, dict[str, object]] = {}
    unresolved_nodes: dict[str, dict[str, object]] = {}
    for edge_index in range(edge_count):
        mac = f"mac-{edge_index:03}"
        ucis = [
            _uci(
                [
                    mac,
                    "dst-mac",
                    "0",
                    "6",
                    "10.0.0.1",
                    "10.0.0.2",
                    str(port),
                    "443",
                    "TCP",
                ]
            )
            for port in range(ucis_per_edge)
        ]
        source = f"src-{edge_index}"
        target = f"unresolved:dst-{edge_index}"
        node_map[source] = {"isAnomaly": False}
        unresolved_nodes[target] = {"isAnomaly": False}
        edges[(source, target)] = _edge(ucis, source, target)
    assert len(patterns) == 100
    assert len({uci for edge in edges.values() for uci in edge["ucis"]}) == 1000

    real_matcher = topology_service.match_uci_pattern
    calls = 0

    def counting_matcher(pattern: str, uci: str) -> bool:
        nonlocal calls
        calls += 1
        return real_matcher(pattern, uci)

    monkeypatch.setattr(topology_service, "match_uci_pattern", counting_matcher)
    TopologyService._mark_anomalies(node_map, unresolved_nodes, edges, {}, patterns)

    expected_nodes = {key: int(key.removeprefix("src-")) < 50 for key in node_map}
    expected_unresolved = {key: int(key.removeprefix("unresolved:dst-")) < 50 for key in unresolved_nodes}
    expected_edges = {key: int(key[0].removeprefix("src-")) < 50 for key in edges}
    assert _graph_state(node_map, unresolved_nodes, edges) == (
        expected_nodes,
        expected_unresolved,
        expected_edges,
    )
    # Retained loop short-circuits, so <100000 alone would also pass before the fix.
    assert calls <= 50
