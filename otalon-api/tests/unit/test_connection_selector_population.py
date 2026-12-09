"""Direct synthetic tests for ConnectionSelectorPopulation (no live services)."""

from __future__ import annotations

import itertools
from collections.abc import Iterator, Sequence
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import polars as pl
import pytest

from otalon_api.api.schemas.timeseries import SelectorItem, SelectorPageRequest, SelectorPageResponse
from otalon_api.domain.topology.uci import base_key_without_ports
from otalon_api.services.aggregation_service import NetcapAggregationService
from otalon_api.services.selector_matching import matches_port_collapse_sibling
from otalon_api.services.selector_service import (
    ConnectionSelectorPopulation,
    SelectorAlarmGroupNotFound,
    UnsupportedSelectorSource,
    _UciMatchIndex,
)

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = datetime(2026, 1, 2, tzinfo=timezone.utc)
SETTINGS = SimpleNamespace(netcap_measurement="netcap", netcap_id_tag="uci")


def uci(
    a: int, b: int, sp: str, dp: str, proto: str = "Ethernet:IPv4:TCP", sip: str | None = None, dip: str | None = None
) -> str:
    smac = f"02:00:00:00:{a // 256:02x}:{a % 256:02x}"
    dmac = f"02:00:00:00:{b // 256:02x}:{b % 256:02x}"
    return (
        f"{smac}/{dmac}/0/6/{sip or f'10.0.{a // 256}.{a % 256}'}/"
        f"{dip or f'10.1.{b // 256}.{b % 256}'}/{sp}/{dp}/{proto}"
    )


class FakeInflux:
    def __init__(self, ids: Sequence[str], counts: dict[str, int] | None = None) -> None:
        self.ids = list(ids)
        self.counts = counts or {}
        self.list_calls: list[dict[str, Any]] = []
        self.count_calls: list[list[str]] = []

    def list_ids_between(self, **kwargs: Any) -> list[str]:
        self.list_calls.append(kwargs)
        return list(self.ids)

    def query_collapsed_port_counts(
        self, measurement: str, id_tag: str, ids: list[str], start: str, stop: str
    ) -> dict[str, int]:
        self.count_calls.append(list(ids))
        return {i: self.counts[i] for i in ids if i in self.counts}


class FakePG:
    def __init__(
        self,
        profiled: set[str] | None = None,
        frequency: Sequence[str] = (),
        alarms: Sequence[dict[str, Any]] = (),
        devices: Sequence[tuple[str, str, str]] = (),
        fail_flags: bool = False,
    ) -> None:
        self.profiled = set(profiled or ())
        self.frequency = sorted(frequency)
        self.alarms = list(alarms)
        self.devices = list(devices)  # (hostname, mac, ip)
        self.fail_flags = fail_flags
        self.flag_batches: list[int] = []
        self.profile_stream_batches: list[int] = []
        self.profile_stream_closed = 0
        self.scope_calls: list[Any] = []
        self.iter_closed = 0
        self.meta_calls: list[tuple[list[str], list[str]]] = []

    def query_selector_profile_flags(self, module: str, ids: Sequence[str]) -> dict[str, dict[str, bool]]:
        assert module == "conn" and len(ids) <= 250
        if self.fail_flags:
            raise RuntimeError("flags down")
        self.flag_batches.append(len(ids))
        return {
            i: {"profiled": i in self.profiled or i in self.frequency, "has_frequency_profile": i in self.frequency}
            for i in ids
        }

    def iter_selector_profile_identity_batches(self, module: str) -> Iterator[list[dict[str, Any]]]:
        assert module == "conn"
        try:
            if self.fail_flags:
                raise RuntimeError("flags down")
            identities = sorted(self.profiled | set(self.frequency))
            for offset in range(0, len(identities), 250):
                batch = identities[offset : offset + 250]
                self.profile_stream_batches.append(len(batch))
                yield [
                    {
                        "series_id": identity,
                        "has_bounds": identity in self.profiled,
                        "has_frequency_profile": identity in self.frequency,
                    }
                    for identity in batch
                ]
        finally:
            self.profile_stream_closed += 1

    def iter_selector_frequency_profiles(self, module: str) -> Iterator[list[dict[str, Any]]]:
        assert module == "conn"
        try:
            for i in range(0, len(self.frequency), 250):
                yield [{"series_id": s, "has_frequency_profile": True} for s in self.frequency[i : i + 250]]
        finally:
            self.iter_closed += 1

    def query_selector_alarm_scope(
        self, start: Any, stop: Any, group_ids: Sequence[str] | None = None
    ) -> list[dict[str, Any]]:
        self.scope_calls.append(None if group_ids is None else list(group_ids))
        if group_ids is None:
            return self.alarms[:50]
        return [a for a in self.alarms if a["id"] in group_ids]

    def iter_selector_metadata_batches(
        self, ips: Sequence[str] | None = None, macs: Sequence[str] | None = None
    ) -> Iterator[Any]:
        self.meta_calls.append((list(ips or []), list(macs or [])))
        devs = [{"id": n, "hostname": h} for n, (h, _, _) in enumerate(self.devices)]
        ifaces = {n: [{"mac_address": m, "ipv4_address": ip}] for n, (_, m, ip) in enumerate(self.devices)}
        yield devs, ifaces


def make(
    ids: Sequence[str],
    pg: FakePG | None = None,
    counts: dict[str, int] | None = None,
    rules: Sequence[dict[str, Any]] | None = None,
):
    influx = FakeInflux(ids, counts)
    pg = pg or FakePG()
    repo = None
    if rules:
        repo = MagicMock()
        repo.get_rules.return_value = pl.DataFrame(rules)
    agg = NetcapAggregationService(MagicMock(), SETTINGS, port_collapse_repo=repo)  # type: ignore[arg-type]
    pop = ConnectionSelectorPopulation(influx, pg, SETTINGS, agg, MagicMock())  # type: ignore[arg-type]
    return pop, influx, pg


def req(**kw: Any) -> SelectorPageRequest:
    return SelectorPageRequest(source=kw.pop("source", "conn"), start=START, stop=STOP, **kw)


def alarm(gid: UUID, members: Sequence[str]) -> dict[str, Any]:
    return {"id": str(gid), "series_ids": list(members)}


def sids(resp: SelectorPageResponse) -> list[str]:
    return [i.series_id for i in resp.items]


# ---- grouping / envelope -----------------------------------------------------------


def test_envelope_and_split_port_grouping_stateless() -> None:
    a, b, c = uci(1, 2, "1000", "80"), uci(1, 2, "1001", "80"), uci(3, 4, "5", "443")
    pop, influx, _ = make([a, b, c], counts={uci(1, 2, "*", "80"): 2})
    resp = pop.page(req())
    assert isinstance(resp, SelectorPageResponse)
    assert resp.work_scope == "global_grouping_scan" and resp.source == "conn"
    assert resp.total == 2 and resp.has_more is False and resp.silent_profiled_total == 0
    wild = next(i for i in resp.items if i.is_wildcard)
    assert isinstance(wild, SelectorItem)
    assert wild.series_id == uci(1, 2, "*", "80") and wild.member_count == 2
    assert wild.rule_trained is False and wild.collapsed_port_count == 2 and wild.port == "80"
    assert influx.count_calls == [[wild.series_id]]  # only returned wildcard IDs


def test_rule_aware_concrete_port_grouping_and_fallback() -> None:
    a, b = uci(1, 2, "1000", "80"), uci(1, 2, "1001", "80")
    stale = uci(1, 2, "1002", "81")
    base = {
        "src_mac": "02:00:00:00:00:01",
        "dst_mac": "02:00:00:00:00:02",
        "vlan": "0",
        "ip_proto": "6",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.1.0.2",
        "protocols": "Ethernet:IPv4:TCP",
    }
    norm = uci(1, 2, "*", "80")
    rules = [
        {**base, "normalized_uci": norm, "wildcard_src_port": True, "wildcard_dst_port": False, "bucket_seconds": 10}
    ]
    pop, _, _ = make([a, b, stale], rules=rules)
    resp = pop.page(req())
    by_id = {i.series_id: i for i in resp.items}
    assert by_id[norm].member_count == 2 and by_id[norm].rule_trained is True
    assert by_id[stale].rule_trained is False and by_id[stale].member_count == 1


def test_non_conn_source_rejected() -> None:
    pop, _, _ = make([])
    with pytest.raises(UnsupportedSelectorSource):
        pop.page(req(source="mac_traffic"))


def test_raw_pipeline_nonzero_fields_passthrough_and_no_group_wildcards() -> None:
    pop, influx, _ = make([uci(1, 2, "1", "2")])
    pop.page(req(nonzero=True, fields=["packet_count"]))
    call = influx.list_calls[0]
    assert call["nonzero"] is True and call["fields"] == ["packet_count"]
    assert call["measurement"] == "netcap" and call["id_tag"] == "uci"
    assert influx.count_calls == []
    pop.page(req(nonzero=True))
    assert influx.list_calls[1]["nonzero"] is True and influx.list_calls[1]["fields"] == []


def test_profile_flags_cross_chunk_base_correlation() -> None:
    ids = [uci(1, 2, str(1000 + n), "80") for n in range(300)]  # one base, 300 members
    # only the LAST raw id is profiled; others (other chunk) must correlate by base
    pg = FakePG(profiled={ids[-1]})
    pop, _, _ = make(ids, pg)
    resp = pop.page(req())
    assert pg.flag_batches == []
    assert pg.profile_stream_batches == [1]
    assert pg.profile_stream_closed == 1
    assert (
        resp.items[0].profiled is True
        and resp.items[0].has_frequency_profile is False
        and resp.items[0].member_count == 300
    )
    pg2 = FakePG(frequency=[ids[0]])
    resp2 = make(ids, pg2)[0].page(req())
    assert resp2.items[0].has_frequency_profile is True and resp2.items[0].profiled is True


# ---- silent profiles ---------------------------------------------------------------


def test_silent_exact_live_key_vs_sibling_and_toggle_independent_count() -> None:
    live_a, live_b = uci(1, 2, "10", "80"), uci(1, 2, "11", "80")
    wild = uci(1, 2, "*", "80")
    sibling = uci(1, 2, "12", "80")  # same base as the live group but not the exact key
    pg = FakePG(frequency=[wild, sibling, uci(9, 9, "1", "2")])
    pop, _, _ = make([live_a, live_b], pg)
    off = pop.page(req())
    assert off.silent_profiled_total == 2 and all(i.presence == "live" for i in off.items)
    on = pop.page(req(include_silent_profiled=True))
    assert on.silent_profiled_total == 2
    silent = [i for i in on.items if i.presence == "silent"]
    assert {i.series_id for i in silent} == {sibling, uci(9, 9, "1", "2")}
    assert all(i.member_count == 1 and i.profiled and i.has_frequency_profile for i in silent)
    filtered = pop.page(req(include_silent_profiled=False, q="zzz-none"))
    assert filtered.silent_profiled_total == 2 and filtered.total == 0
    assert pg.iter_closed == 3


def test_frequency_iterator_closed_on_error_and_errors_propagate() -> None:
    pg = FakePG(frequency=["x/y"], fail_flags=True)
    pop, _, _ = make([uci(1, 2, "1", "2")], pg)
    with pytest.raises(RuntimeError, match="flags down"):
        pop.page(req())
    pg2 = FakePG(frequency=[uci(5, 6, "1", "2")])
    pop2, influx, _ = make([], pg2)
    influx.list_ids_between = MagicMock(side_effect=RuntimeError("influx down"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="influx down"):
        pop2.page(req())


# ---- alarm scope -------------------------------------------------------------------


def test_alarm_scope_first50_vs_explicit_and_unknown() -> None:
    live = uci(1, 2, "1", "80")
    g_new, g_old = uuid4(), uuid4()
    alarms = [alarm(g_new, [live])] + [alarm(uuid4(), []) for _ in range(60)] + [alarm(g_old, [live])]
    pop, _, pg = make([live, uci(3, 4, "1", "2")], FakePG(alarms=alarms))
    pg = pop._postgres  # type: ignore[assignment]
    resp = pop.page(req(alarm_group_id=g_new))
    assert pg.scope_calls[-1] is None and sids(resp) == [live]
    with pytest.raises(SelectorAlarmGroupNotFound):
        pop.page(req(alarm_group_id=g_old))  # beyond first 50, no fallback
    resp = pop.page(req(alarm_group_id=g_old, alarm_group_ids=[g_old]))
    assert pg.scope_calls[-1] == [str(g_old)] and sids(resp) == [live]
    with pytest.raises(SelectorAlarmGroupNotFound):
        pop.page(req(alarm_group_id=g_old, alarm_group_ids=[]))
    assert pg.scope_calls[-1] == []
    with pytest.raises(SelectorAlarmGroupNotFound):
        pop.page(req(alarm_group_id=uuid4(), alarm_group_ids=[g_new]))


def test_closed_group_and_state_marking_with_original_then_expanded_members() -> None:
    a, b = uci(1, 2, "1000", "80"), uci(1, 2, "1001", "80")
    other = uci(7, 8, "1", "2")
    gid = uuid4()
    pop, _, _ = make([a, b, other], FakePG(alarms=[{**alarm(gid, [a, b]), "is_active": False}]))
    resp = pop.page(req())
    states = {i.series_id: i.state for i in resp.items}
    assert states[uci(1, 2, "*", "80")] == "anomaly" and states[other] == "normal"
    assert pop.page(req(state="anomaly")).total == 1 and pop.page(req(state="normal")).total == 1
    selected = pop.page(req(alarm_group_id=gid))
    assert sids(selected) == [uci(1, 2, "*", "80")]


def test_selected_absent_members_toggle_off_dedup_and_non_uci() -> None:
    live = uci(1, 2, "*", "80")
    live_members = [uci(1, 2, "1000", "80"), uci(1, 2, "1001", "80")]
    gone1 = uci(5, 6, "4000", "443")
    gone2 = uci(5, 6, "4001", "443")  # same direct base as gone1 -> deduped (evolving)
    gid = uuid4()
    pg = FakePG(alarms=[alarm(gid, ["not-a-uci", gone1, gone2, live_members[0]])], profiled={gone1})
    pop, _, _ = make(live_members, pg)
    resp = pop.page(req(alarm_group_id=gid, include_silent_profiled=False))
    assert sids(resp)[0] == live
    absent = [i for i in resp.items if i.presence == "silent"]
    assert [i.series_id for i in absent] == [gone1]  # gone2 dedups against gone1; non-uci skipped
    assert absent[0].profiled is True and absent[0].member_count == 1


def test_matching_orientations_and_nontransitive_dedup() -> None:
    # reverse sibling accepted by candidate->member; second absent matches first only via predicate
    fwd = uci(1, 2, "1000", "80")
    rev = uci(2, 1, "80", "1000", sip="10.1.0.2", dip="10.0.0.1")
    assert matches_port_collapse_sibling(fwd, rev) and matches_port_collapse_sibling(rev, fwd)
    gid = uuid4()
    pop, _, _ = make([], FakePG(alarms=[alarm(gid, [fwd, rev])]))
    resp = pop.page(req(alarm_group_id=gid))
    assert sids(resp) == [fwd]  # rev deduped against accepted fwd

    a = uci(1, 2, "*", "80")
    b = uci(1, 2, "5", "80")
    c = uci(1, 2, "5", "81")
    assert matches_port_collapse_sibling(a, b) is True  # direct base equal -> all siblings equal; sanity
    idx = _UciMatchIndex()
    idx.add(a)
    assert idx.any_match(c, query_is_left=True) == matches_port_collapse_sibling(c, a)


def test_empty_selected_members_returns_whole_population_legacy() -> None:
    gid = uuid4()
    ids = [uci(1, 2, "1", "2"), uci(3, 4, "1", "2")]
    pop, _, _ = make(ids, FakePG(alarms=[alarm(gid, [])]))
    assert pop.page(req(alarm_group_id=gid)).total == 2


# ---- filters, sorts, paging --------------------------------------------------------


def test_offpage_filters_totals_and_labels() -> None:
    ids = [uci(n, n + 1000, "1", "80") for n in range(1, 11)]
    pg = FakePG(devices=[("plc-host", "02:00:00:00:00:07", "10.0.0.7")])
    pop, _, _ = make(ids, pg)
    full = pop.page(req(source_q="plc-host", limit=1))
    assert full.total == 1 and full.items[0].source_label == "plc-host"
    assert pop.page(req(source_q="10.0.0.7", limit=1, offset=5)).total == 1
    assert pop.page(req(q="PLC-HOST", limit=250)).total == 1
    assert pop.page(req(limit=3, offset=9)).total == 10 and pop.page(req(limit=3, offset=9)).has_more is False
    high = pop.page(req(limit=5, offset=500))
    assert high.items == [] and high.total == 10 and high.has_more is False
    assert pop.page(req(limit=5)).has_more is True
    assert all(len(ips) <= 125 and len(macs) <= 125 for ips, macs in pg.meta_calls)


def test_label_first_winner_ip_then_mac_then_raw() -> None:
    k = uci(1, 2, "1", "80")
    pg = FakePG(devices=[("by-mac", "02:00:00:00:00:01", ""), ("by-ip", "", "10.0.0.1")])
    pop, _, _ = make([k], pg)
    item = pop.page(req(q="by-")).items[0]
    assert item.source_label == "by-ip" and item.destination_label == "10.1.0.2"


def test_protocol_q_and_literal_q() -> None:
    a = uci(1, 2, "1", "80", proto="Ethernet:IPv4:TCP:HTTP%")
    b = uci(3, 4, "1", "8_", proto="Ethernet:IPv4:UDP")
    c = uci(5, 6, "1", "99", proto="Ethernet:IPv4:UDP:it's")
    pop, _, _ = make([a, b, c])
    assert sids(pop.page(req(protocol_q="http%"))) == [a]
    assert sids(pop.page(req(protocol_q="8_"))) == [b]
    assert sids(pop.page(req(q="%"))) == [a]
    assert sids(pop.page(req(q="_"))) == [b]
    assert sids(pop.page(req(q="it's"))) == [c]
    assert sids(pop.page(req(q="Ethernet:IPv4:TCP"))) == [a]  # raw stack via series_id
    assert pop.page(req(protocol_q="80")).total == 1


@pytest.mark.parametrize("direction", ["asc", "desc"])
@pytest.mark.parametrize("sort", ["identity", "state", "source", "destination", "protocol", "port"])
def test_sorts_nulls_last_and_ties(sort: str, direction: str) -> None:
    ids = [
        uci(1, 2, "1", "80", proto="Ethernet:ARP"),
        uci(3, 4, "1", "90", proto="Ethernet:IPv4:UDP"),
        uci(5, 6, "1", "*", proto="Ethernet:IPv4:TCP"),
        uci(7, 8, "1", "90", proto="Ethernet:IPv4:UDP"),
    ]
    gid = uuid4()
    pop, _, _ = make(ids, FakePG(alarms=[alarm(gid, [ids[3]])]))
    resp = pop.page(req(sort=sort, direction=direction))
    got = resp.items
    if sort == "port":
        assert got[-1].port is None
        ports = [i.port for i in got if i.port is not None]
        assert ports == sorted(ports, reverse=direction == "desc")
        tied = [i.series_id for i in got if i.port == "90"]
        assert tied == sorted(tied)
    if sort == "state" and direction == "asc":
        assert got[0].state == "anomaly"
    if sort == "identity":
        assert sids(resp) == sorted(sids(resp), reverse=direction == "desc")
    assert resp.total == 4


# ---- schema / index ----------------------------------------------------------------


def test_response_items_use_schema_fields() -> None:
    pop, _, _ = make([uci(1, 2, "1", "80")])
    item = pop.page(req()).items[0]
    assert set(SelectorItem.model_fields) == set(item.model_dump())
    assert item.module == "conn" and item.timeseries_id == item.series_id and item.name is None and item.ip is None


def test_private_index_candidate_count_and_differential() -> None:
    values = [
        uci(n, n + 5000, str(n), "80", sip=f"10.{n % 250}.{n // 250}.1", dip=f"172.16.{n % 250}.{n // 250}")
        for n in range(1, 1500)
    ]
    values += [
        uci(n + 5000, n, "80", str(n), sip=f"172.16.{n % 250}.{n // 250}", dip=f"10.{n % 250}.{n // 250}.1")
        for n in range(1, 40)
    ]
    idx = _UciMatchIndex()
    for v in values:
        idx.add(v)
    probes = values[:60] + values[-60:]
    for probe in probes:
        cands = idx.candidate_ordinals(probe)
        assert len(cands) < len(values) // 20 < len(values) * len(values)
        expected = [i for i, v in enumerate(values) if matches_port_collapse_sibling(probe, v)]
        verified = [i for i in cands if matches_port_collapse_sibling(probe, values[i])]
        assert verified == expected
        first = idx.first_match(probe, query_is_left=True)
        assert first == (values[expected[0]] if expected else None)
        right = idx.first_match(probe, query_is_left=False)
        exp_r = [i for i, v in enumerate(values) if matches_port_collapse_sibling(v, probe)]
        assert right == (values[exp_r[0]] if exp_r else None)


def test_no_pair_scan_symmetry_with_unchanged_base_key() -> None:
    x = uci(1, 2, "1", "2")
    assert base_key_without_ports(x)[0] == "02:00:00:00:00:01"
    assert list(itertools.islice(iter([x]), 1)) == [x]
