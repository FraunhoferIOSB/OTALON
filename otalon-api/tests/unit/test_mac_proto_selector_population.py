"""Synthetic unit tests for the MAC/protocol selector population (D8)."""

from __future__ import annotations

import sys
from collections.abc import Iterator, Sequence
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pandas as pd
import pytest

from otalon_api.api.schemas.timeseries import SelectorPageRequest
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.services.selector_service import (
    ConnectionSelectorPopulation,
    SelectorAlarmGroupNotFound,
    SelectorService,
    UnsupportedSelectorSource,
)
from otalon_api.services.selector_source_population import SourceSelectorPopulation, is_excluded_mac

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = datetime(2026, 1, 2, tzinfo=timezone.utc)
GROUP_A = "00000000-0000-0000-0000-00000000000a"
GROUP_B = "00000000-0000-0000-0000-00000000000b"


def make_request(source: str, **kwargs: Any) -> SelectorPageRequest:
    data: dict[str, Any] = {"source": source, "start": START, "stop": STOP}
    data.update(kwargs)
    return SelectorPageRequest.model_validate(data)


class FakeInflux:
    """In-memory selector repository stand-in with explicitly bounded stream batches."""

    def __init__(self, ids: Sequence[str], *, mac: bool) -> None:
        self.ids = sorted(set(ids))
        self.mac = mac
        self.calls: list[dict[str, Any]] = []
        self.protocol_stream_calls: list[dict[str, Any]] = []
        self.protocol_stream_batch_sizes: list[int] = []
        self.protocol_stream_closed = 0
        self.protocol_stream_cancelled = 0
        self.fail = False

    def query_selector_distinct_page(self, **kw: Any) -> Any:
        self.calls.append(kw)
        if self.fail:
            raise RuntimeError("influx down")
        assert kw["limit"] <= 250
        pool = [i for i in self.ids if not (kw.get("exclude_multicast_mac") and is_excluded_mac(i))]
        if kw.get("allowed_ids") is not None:
            pool = [i for i in pool if i in kw["allowed_ids"]]
        if kw.get("selected_mac_ids") is not None:
            # Case-insensitive selected-MAC predicate, applied before count/page.
            selected = {s.lower() for s in kw["selected_mac_ids"]}
            pool = [i for i in pool if i.lower() in selected]
        if kw.get("metadata_match_mac_ids") is not None:
            metadata_matches = {s.lower() for s in kw["metadata_match_mac_ids"]}
            needle = str(kw.get("q") or "").lower()
            pool = [i for i in pool if needle in i.lower() or i.lower() in metadata_matches]
        pool.sort(reverse=kw.get("direction") == "desc")
        page = pool[kw["offset"] : kw["offset"] + kw["limit"]]
        return SimpleNamespace(
            items=page,
            total=len(pool),
            limit=kw["limit"],
            offset=kw["offset"],
            has_more=kw["offset"] + len(page) < len(pool),
        )

    def iter_selector_protocol_ids(self, **kw: Any) -> Iterator[list[str]]:
        self.protocol_stream_calls.append(kw)
        if self.fail:
            raise RuntimeError("influx down")

        def batches() -> Iterator[list[str]]:
            try:
                for offset in range(0, len(self.ids), 250):
                    batch = self.ids[offset : offset + 250]
                    self.protocol_stream_batch_sizes.append(len(batch))
                    yield batch
            finally:
                self.protocol_stream_closed += 1

        return batches()


class FakePostgres:
    def __init__(
        self,
        profiles: Sequence[str] = (),
        groups: Sequence[dict[str, Any]] = (),
        devices: Sequence[tuple[dict[str, Any], list[dict[str, Any]]]] = (),
        flags: dict[str, dict[str, bool]] | None = None,
    ) -> None:
        self.profiles = sorted(profiles)
        self.groups = list(groups)
        self.devices = list(devices)
        self.flags = flags or {}
        self.scope_calls: list[Any] = []
        self.iterators_closed = 0
        self.metadata_closed = 0

    def iter_selector_frequency_profiles(self, module: str) -> Iterator[list[dict[str, Any]]]:
        try:
            for i in range(0, len(self.profiles), 250):
                yield [{"series_id": s, "has_frequency_profile": True} for s in self.profiles[i : i + 250]]
        finally:
            self.iterators_closed += 1

    def query_selector_profile_flags(self, module: str, ids: Sequence[str]) -> dict[str, dict[str, bool]]:
        assert len(ids) <= 250
        return {i: self.flags.get(i, {"profiled": False, "has_frequency_profile": False}) for i in ids}

    def query_selector_alarm_scope(self, start: Any, stop: Any, group_ids: Any) -> list[dict[str, Any]]:
        self.scope_calls.append(group_ids)
        if group_ids is None:
            return self.groups[:50]
        return [g for g in self.groups if str(g["id"]) in group_ids]

    def iter_selector_metadata_batches(
        self, ips: Any = None, macs: Any = None
    ) -> Iterator[tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]]]]:
        try:
            devs = [d for d, _ in self.devices]
            ifs = {int(d["id"]): i for d, i in self.devices}
            yield devs, ifs
        finally:
            self.metadata_closed += 1


class FakeResolver:
    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = mapping or {}
        self.calls: list[list[str]] = []

    def resolve_many(self, ids: list[str]) -> list[str]:
        self.calls.append(list(ids))
        return [self.mapping.get(i, i) for i in ids]


def build(influx: FakeInflux, pg: FakePostgres, resolver: FakeResolver | None = None) -> SourceSelectorPopulation:
    return SourceSelectorPopulation(
        influx,  # type: ignore[arg-type]
        pg,  # type: ignore[arg-type]
        MagicMock(),
        resolver or FakeResolver(),
    )


def mac_group(gid: str, series: list[str], enrichment_macs: list[str] | None = None) -> dict[str, Any]:
    enrichment = {"mac": [{"series_id": m} for m in enrichment_macs]} if enrichment_macs else {}
    return {"id": gid, "series_ids": series, "enrichment": enrichment, "protocols": []}


# ---------------------------------------------------------------- dispatch


def test_service_dispatches_conn_and_sources() -> None:
    service = SelectorService(MagicMock(), MagicMock(), MagicMock(), MagicMock(), FakeResolver())
    conn_resp = MagicMock()
    src_resp = MagicMock()
    service._conn = MagicMock(spec=ConnectionSelectorPopulation)
    service._conn.page.return_value = conn_resp
    service._source = MagicMock(spec=SourceSelectorPopulation)
    service._source.page.return_value = src_resp
    assert service.page(make_request("conn")) is conn_resp
    assert service.page(make_request("mac_traffic")) is src_resp
    assert service.page(make_request("proto_traffic")) is src_resp


def test_source_population_rejects_conn() -> None:
    pop = build(FakeInflux([], mac=True), FakePostgres())
    with pytest.raises(UnsupportedSelectorSource):
        pop.page(make_request("conn"))


# ---------------------------------------------------------------- MAC fast path


def test_mac_default_highoffset_bounded_reads_and_true_total() -> None:
    ids = [f"a0:00:00:00:{n // 256:02x}:{n % 256:02x}" for n in range(1200)]
    influx = FakeInflux(ids + ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff"], mac=True)
    pg = FakePostgres()
    pop = build(influx, pg)
    far = pop.page(make_request("mac_traffic", offset=5000, limit=250))
    assert far.items == []
    assert far.total == 1200
    assert far.has_more is False
    assert far.work_scope == "database_page"
    page = pop.page(make_request("mac_traffic", offset=1000, limit=250))
    assert len(page.items) == 200 and page.has_more is False
    assert all(c["limit"] <= 250 for c in influx.calls)
    assert all(c["exclude_multicast_mac"] is True for c in influx.calls)


def test_mac_identity_desc_and_flags_and_enrichment() -> None:
    devices: list[tuple[dict[str, Any], list[dict[str, Any]]]] = [
        (
            {"id": 1, "hostname": None, "product_name": "Prod", "device_family": "Fam"},
            [
                {"mac_address": "AA:00:00:00:00:02", "ipv4_address": "192.168.0.2"},
                {"mac_address": "aa:00:00:00:00:04", "ipv4_address": "192.168.0.4"},
            ],
        ),
        (
            {"id": 2, "hostname": "late", "product_name": None, "device_family": None},
            [{"mac_address": "aa:00:00:00:00:04", "ipv4_address": "192.168.0.99"}],
        ),
    ]
    pg = FakePostgres(devices=devices, flags={"aa:00:00:00:00:04": {"profiled": True, "has_frequency_profile": False}})
    influx = FakeInflux(["aa:00:00:00:00:04", "AA:00:00:00:00:02", "aa:00:00:00:00:06"], mac=True)
    resp = build(influx, pg).page(make_request("mac_traffic", direction="desc"))
    assert [i.series_id for i in resp.items] == ["aa:00:00:00:00:06", "aa:00:00:00:00:04", "AA:00:00:00:00:02"]
    by_id = {i.series_id: i for i in resp.items}
    assert by_id["aa:00:00:00:00:04"].name == "Prod"  # first winner, product_name over family
    assert by_id["aa:00:00:00:00:04"].ip == "192.168.0.4"
    assert by_id["AA:00:00:00:00:02"].ip == "192.168.0.2"  # lowercase, untrimmed lookup
    assert by_id["aa:00:00:00:00:06"].name is None and by_id["aa:00:00:00:00:06"].display_label == "aa:00:00:00:00:06"
    assert by_id["aa:00:00:00:00:04"].profiled is True
    assert pg.metadata_closed >= 1


@pytest.mark.parametrize(
    "mac,expected",
    [
        ("ff:ff:ff:ff:ff:ff", True),
        ("FF-FF-FF-FF-FF-FF", True),
        ("01:00:5e:00:00:01", True),
        ("a1:bb:00:00:00:01", True),
        ("a0:bb:00:00:00:01", False),
        ("", False),
        ("zz", False),
        ("not-a-mac", False),
        ("b", True),
        ("c", False),
    ],
)
def test_multicast_rule_matches_ui(mac: str, expected: bool) -> None:
    assert is_excluded_mac(mac) is expected


# ---------------------------------------------------------------- SQL


def _capture_sql(**kwargs: Any) -> str:
    repo = InfluxRepository.__new__(InfluxRepository)
    repo.database = "db"
    client = MagicMock()
    client.query.return_value = SimpleNamespace(to_pandas=lambda: pd.DataFrame({"total": [0], "series_id": [None]}))
    repo._client = client  # type: ignore[attr-defined]
    base: dict[str, Any] = {
        "measurement": "mac_traffic",
        "id_tag": "mac_address",
        "start": "2026-01-01T00:00:00Z",
        "stop": "2026-01-02T00:00:00Z",
    }
    base.update(kwargs)
    repo.query_selector_distinct_page(**base)
    return str(client.query.call_args.args[0])


def test_sql_multicast_predicate_shape_and_default_unchanged() -> None:
    default = _capture_sql()
    assert "regexp_replace" not in default
    flagged = _capture_sql(exclude_multicast_mac=True)
    assert "regexp_replace(lower(series_id), '[^a-f0-9]', '', 'g')" in flagged
    assert "'ffffffffffff'" in flagged
    assert "'^([a-f0-9][13579bdf]|[13579bdf]$)'" in flagged
    assert flagged.startswith(default.split(", eligible AS")[0])
    assert flagged.count("series_id <> ''") == 1


def test_sql_multicast_flag_type_and_source_boundary() -> None:
    with pytest.raises(ValueError):
        _capture_sql(exclude_multicast_mac="yes")
    with pytest.raises(ValueError):
        _capture_sql(exclude_multicast_mac=1)
    with pytest.raises(ValueError):
        _capture_sql(measurement="proto_traffic", id_tag="protocol", exclude_multicast_mac=True)
    assert "regexp_replace" not in _capture_sql(measurement="proto_traffic", id_tag="protocol")


# ---------------------------------------------------------------- scan path


def test_mac_q_name_ip_sort_nulls_last_and_global_q() -> None:
    devices = [
        (
            {"id": 1, "hostname": "zeta", "product_name": None, "device_family": None},
            [{"mac_address": "aa:00:00:00:00:02", "ipv4_address": "192.168.0.2"}],
        ),
        (
            {"id": 2, "hostname": "alpha", "product_name": None, "device_family": None},
            [{"mac_address": "aa:00:00:00:00:04", "ipv4_address": "192.168.0.4"}],
        ),
    ]
    pg = FakePostgres(devices=devices)
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04", "aa:00:00:00:00:06"], mac=True)
    pop = build(influx, pg)
    asc = pop.page(make_request("mac_traffic", sort="name"))
    assert [i.name for i in asc.items] == ["alpha", "zeta", None]
    desc = pop.page(make_request("mac_traffic", sort="name", direction="desc"))
    assert [i.name for i in desc.items] == ["zeta", "alpha", None]
    ip_desc = pop.page(make_request("mac_traffic", sort="ip", direction="desc"))
    assert [i.ip for i in ip_desc.items] == ["192.168.0.4", "192.168.0.2", None]
    q = pop.page(make_request("mac_traffic", q="ALPHA"))
    assert q.total == 1 and q.items[0].series_id == "aa:00:00:00:00:04"
    assert q.work_scope == "database_page"
    ipq = pop.page(make_request("mac_traffic", q="192.168.0.2"))
    assert [i.series_id for i in ipq.items] == ["aa:00:00:00:00:02"]


def test_scan_offset_beyond_buffer_bounded_and_correct() -> None:
    ids = [f"a0:00:00:00:{n // 256:02x}:{n % 256:02x}" for n in range(900)]
    influx = FakeInflux(ids, mac=True)
    pop = build(influx, FakePostgres())
    resp = pop.page(make_request("mac_traffic", sort="state", offset=600, limit=250))
    expected = sorted(ids)[600:850]
    assert [i.series_id for i in resp.items] == expected
    assert resp.total == 900 and resp.has_more is True
    assert all(c["limit"] <= 250 for c in influx.calls)
    far = pop.page(make_request("mac_traffic", sort="state", offset=2000))
    assert far.items == [] and far.total == 900


def _trace_rank_buffer_lengths(run: Any) -> list[int]:
    """Observe ``len(buffer)`` before every executed line (and at return) of ``_rank_pass``.

    Uses the real production frame's local ``buffer`` so that transient
    append-then-trim growth is visible; nothing here relaxes or renames it.
    """
    target = SourceSelectorPopulation._rank_pass.__code__
    observed: list[int] = []

    def local_trace(frame: Any, event: str, arg: Any) -> Any:
        if event in ("line", "return"):
            buffer = frame.f_locals.get("buffer")
            if buffer is not None:
                observed.append(len(buffer))
        return local_trace

    def global_trace(frame: Any, event: str, arg: Any) -> Any:
        return local_trace if frame.f_code is target else None

    previous = sys.gettrace()
    sys.settrace(global_trace)
    try:
        run()
    finally:
        sys.settrace(previous)
    return observed


def _rank_ids(n: int) -> list[str]:
    return [f"a0:00:00:00:{k // 256:02x}:{k % 256:02x}" for k in range(n)]


@pytest.mark.parametrize("offset", [0, 600])
@pytest.mark.parametrize("case", ["state_ties", "identity_desc_q", "state_anomaly_first"])
def test_rank_pass_buffer_never_exceeds_batch_and_page_is_globally_sorted(case: str, offset: int) -> None:
    ids = _rank_ids(900)
    groups: list[dict[str, Any]] = []
    if case == "state_ties":
        kwargs: dict[str, Any] = {"sort": "state"}
        expected = sorted(ids)
    elif case == "identity_desc_q":
        kwargs = {"sort": "identity", "direction": "desc", "q": "a0:", "state": "normal"}
        expected = sorted(ids, reverse=True)
    else:
        anomalous = ids[::3]
        groups = [mac_group(GROUP_A, anomalous)]
        kwargs = {"sort": "state"}
        anomalous_set = set(anomalous)
        expected = sorted(anomalous) + sorted(i for i in ids if i not in anomalous_set)
    influx = FakeInflux(ids, mac=True)
    pop = build(influx, FakePostgres(groups=groups))
    request = make_request("mac_traffic", offset=offset, limit=250, **kwargs)
    holder: list[Any] = []

    observed = _trace_rank_buffer_lengths(lambda: holder.append(pop.page(request)))

    resp = holder[0]
    assert observed, "trace never observed the _rank_pass local buffer"
    assert max(observed) <= 250
    assert [i.series_id for i in resp.items] == expected[offset : offset + 250]
    assert resp.total == 900
    assert resp.has_more is (offset + len(resp.items) < 900)
    assert resp.work_scope == "global_metadata_scan"
    assert all(c["limit"] <= 250 for c in influx.calls)


def test_state_sort_anomaly_first_and_state_filter_counts() -> None:
    pg = FakePostgres(groups=[mac_group(GROUP_A, ["aa:00:00:00:00:04"])])
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04", "aa:00:00:00:00:06"], mac=True)
    pop = build(influx, pg)
    resp = pop.page(make_request("mac_traffic", sort="state"))
    assert [i.state for i in resp.items] == ["anomaly", "normal", "normal"]
    only = pop.page(make_request("mac_traffic", state="anomaly"))
    assert only.total == 1 and only.items[0].series_id == "aa:00:00:00:00:04"


# ---------------------------------------------------------------- alarm scope


def test_alarm_scope_first50_explicit_empty_and_missing() -> None:
    groups = [mac_group(GROUP_A, ["aa:00:00:00:00:02"])]
    pg = FakePostgres(groups=groups)
    influx = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    pop = build(influx, pg)
    pop.page(make_request("mac_traffic"))
    pop.page(make_request("mac_traffic", alarm_group_ids=[]))
    pop.page(make_request("mac_traffic", alarm_group_ids=[GROUP_A]))
    assert pg.scope_calls == [None, [], [GROUP_A]]
    empty = pop.page(make_request("mac_traffic", alarm_group_ids=[]))
    assert empty.items[0].state == "normal"
    with pytest.raises(SelectorAlarmGroupNotFound):
        pop.page(make_request("mac_traffic", alarm_group_id=GROUP_B))


def test_mac_selected_group_filters_live_not_uci_and_silent_leaks_normal() -> None:
    uci = "aa:00:00:00:00:02/bb:00:00:00:00:09/0/6/1.1.1.1/2.2.2.2/1/2/p"
    pg = FakePostgres(
        profiles=["aa:00:00:00:00:08", "AA:00:00:00:00:02"],
        groups=[mac_group(GROUP_A, ["AA:00:00:00:00:02", uci], enrichment_macs=["aa:00:00:00:00:06"])],
    )
    influx = FakeInflux(["aa:00:00:00:00:02", "aa:00:00:00:00:04", "aa:00:00:00:00:06", "bb:00:00:00:00:08"], mac=True)
    pop = build(influx, pg)
    resp = pop.page(make_request("mac_traffic", alarm_group_id=GROUP_A, include_silent_profiled=True))
    live = [i for i in resp.items if i.presence == "live"]
    silent = [i for i in resp.items if i.presence == "silent"]
    assert [i.series_id for i in live] == ["aa:00:00:00:00:02", "aa:00:00:00:00:06"]
    assert all(i.state == "anomaly" for i in live)
    # exact spelling dedup: "AA:..:02" differs in case from the live key and is NOT suppressed
    assert sorted(i.series_id for i in silent) == ["AA:00:00:00:00:02", "aa:00:00:00:00:08"]
    assert all(i.state == "normal" and i.name is None and i.ip is None for i in silent)
    assert resp.silent_profiled_total == 2
    assert pg.iterators_closed >= 1


def test_silent_total_independent_of_toggle_and_multicast_profiles_dropped() -> None:
    pg = FakePostgres(profiles=["aa:00:00:00:00:02", "aa:00:00:00:00:08", "01:00:5e:00:00:01"])
    influx = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    pop = build(influx, pg)
    off = pop.page(make_request("mac_traffic"))
    on = pop.page(make_request("mac_traffic", include_silent_profiled=True))
    assert off.silent_profiled_total == on.silent_profiled_total == 1
    assert [i.series_id for i in on.items] == ["aa:00:00:00:00:02", "aa:00:00:00:00:08"]
    assert on.total == 2 and off.total == 1
    assert on.items[1].profiled is True and on.items[1].has_frequency_profile is True


# ---------------------------------------------------------------- protocols


def test_proto_raw_ids_labels_and_fallback() -> None:
    from otalon_api.domain.netcap.models import proto_series_hash

    h = proto_series_hash("Ethernet:IPv4:TCP")
    resolver = FakeResolver({h: "Ethernet:IPv4:TCP"})
    influx = FakeInflux([h, "99999", "Ethernet:IPv4:UDP"], mac=False)
    resp = build(influx, FakePostgres(), resolver).page(make_request("proto_traffic"))
    by_id = {i.series_id: i for i in resp.items}
    assert by_id[h].protocol == "Ethernet:IPv4:TCP" and by_id[h].timeseries_id == h
    assert by_id["99999"].protocol == "99999"
    assert by_id["Ethernet:IPv4:UDP"].display_label == "Ethernet:IPv4:UDP"
    assert all("exclude_multicast_mac" not in c for c in influx.calls)


def test_proto_selected_group_matches_raw_or_label_and_silent_known_stacks() -> None:
    from otalon_api.domain.netcap.models import proto_series_hash

    tcp = "Ethernet:IPv4:TCP"
    h = proto_series_hash(tcp)
    resolver = FakeResolver({h: tcp})
    groups = [{"id": GROUP_A, "series_ids": [tcp], "protocols": [], "enrichment": {}}]
    pg = FakePostgres(profiles=[h, "7777", tcp], groups=groups)
    influx = FakeInflux([h, "Ethernet:IPv4:UDP"], mac=False)
    resp = build(influx, pg, resolver).page(
        make_request("proto_traffic", alarm_group_id=GROUP_A, include_silent_profiled=True)
    )
    live = [i for i in resp.items if i.presence == "live"]
    silent = [i for i in resp.items if i.presence == "silent"]
    assert [i.series_id for i in live] == [h] and live[0].state == "anomaly"
    # profile h and tcp compare equal to the selected live label -> suppressed; 7777 remains
    assert [i.series_id for i in silent] == ["7777"]
    assert silent[0].state == "normal" and silent[0].protocol == "7777"
    assert resp.silent_profiled_total == 1


def test_proto_vocabulary_stream_batches_exact_silent_total_and_scope_aliases() -> None:
    from otalon_api.domain.netcap.models import proto_series_hash

    readable = "Ethernet:IPv4:TCP"
    hashed = proto_series_hash(readable)
    unknown_hash = "987654321"
    ids = [hashed, readable, "raw-readable", unknown_hash, "999999999"]
    ids.extend(f"unknown-{n:04d}" for n in range(747))
    resolver = FakeResolver({hashed: readable})
    profiles = [hashed, readable, unknown_hash, "raw-readable", "silent-unknown"]
    pg = FakePostgres(
        profiles=profiles,
        groups=[{"id": GROUP_A, "series_ids": [readable], "protocols": [], "enrichment": {}}],
    )
    influx = FakeInflux(ids, mac=False)
    pop = build(influx, pg, resolver)

    off = pop.page(make_request("proto_traffic", offset=250, limit=250))
    assert off.silent_profiled_total == 1
    assert [item.series_id for item in off.items] == sorted(ids)[250:500]
    assert off.total == len(ids) and off.has_more is True
    assert len(influx.protocol_stream_calls) == 1
    assert influx.protocol_stream_closed == 1
    assert influx.protocol_stream_calls[0] == {
        "start": START.isoformat(),
        "stop": STOP.isoformat(),
        "nonzero": False,
        "fields": [],
    }
    assert len(influx.calls) == 1
    assert len(influx.calls) == 1

    on = pop.page(make_request("proto_traffic", offset=250, limit=250, include_silent_profiled=True))
    assert on.silent_profiled_total == off.silent_profiled_total
    expected_with_silent = sorted([*ids, "silent-unknown"])
    assert [item.series_id for item in on.items] == expected_with_silent[250:500]
    assert on.total == len(ids) + 1 and on.has_more is True
    assert len(influx.protocol_stream_calls) == 2
    assert influx.protocol_stream_closed == 2

    selected = pop.page(make_request("proto_traffic", alarm_group_id=GROUP_A, include_silent_profiled=True))
    assert [item.series_id for item in selected.items if item.presence == "live"] == [hashed, readable]
    assert sorted(item.series_id for item in selected.items if item.presence == "silent") == [
        unknown_hash,
        "raw-readable",
        "silent-unknown",
    ]
    assert selected.silent_profiled_total == 3

    empty_scope = pop.page(make_request("proto_traffic", alarm_group_ids=[], include_silent_profiled=True))
    assert all(item.state == "normal" for item in empty_scope.items if item.presence == "live")
    assert empty_scope.silent_profiled_total == 1
    assert influx.protocol_stream_batch_sizes[:4] == [250, 250, 250, 2]
    assert all(size <= 250 for size in influx.protocol_stream_batch_sizes)


def test_protocol_repository_stream_uses_reader_and_closes_on_exhaustion_and_early_close() -> None:
    class FakeColumn:
        def __init__(self, values: list[str]) -> None:
            self.values = values

        def __len__(self) -> int:
            return len(self.values)

        def __getitem__(self, index: int) -> Any:
            return SimpleNamespace(as_py=lambda: self.values[index])

    class FakeSchema:
        def get_field_index(self, name: str) -> int:
            return 0 if name == "series_id" else -1

    class FakeRecordBatch:
        schema = FakeSchema()

        def __init__(self, values: list[str]) -> None:
            self.values = values

        def column(self, index: int) -> FakeColumn:
            assert index == 0
            return FakeColumn(self.values)

    class FakeReader:
        schema = FakeSchema()

        def __init__(self, values: list[str]) -> None:
            self.values = values
            self.closed = 0
            self.cancelled = 0

        def __iter__(self) -> Iterator[FakeRecordBatch]:
            yield FakeRecordBatch(self.values)

        def close(self) -> None:
            self.closed += 1

        def cancel(self) -> None:
            self.cancelled += 1

    repo = InfluxRepository.__new__(InfluxRepository)
    repo.database = "db"
    values = [f"proto-{n:04d}" for n in range(501)]
    reader = FakeReader(values)
    client = MagicMock()
    client.query.return_value = reader
    repo._client = client  # type: ignore[attr-defined]

    batches = repo.iter_selector_protocol_ids(start=START.isoformat(), stop=STOP.isoformat())
    result = list(batches)
    assert [len(batch) for batch in result] == [250, 250, 1]
    assert [item for batch in result for item in batch] == values
    assert reader.closed == 1 and reader.cancelled == 0
    args, kwargs = client.query.call_args
    assert kwargs["mode"] == "reader"
    assert "SELECT series_id FROM eligible ORDER BY series_id ASC" in args[0]
    assert "TRIM(CAST(\"protocol\" AS VARCHAR)) AS series_id" in args[0]
    assert "time >=" in args[0] and "time <=" in args[0]

    early_reader = FakeReader(values)
    client.query.return_value = early_reader
    early = repo.iter_selector_protocol_ids(start=START.isoformat(), stop=STOP.isoformat())
    assert len(next(early)) == 250
    early.close()
    assert early_reader.cancelled == 1 and early_reader.closed == 1

    from otalon_api.domain.netcap.models import PROTO_FEATURES

    nonzero_reader = FakeReader(values[:1])
    client.query.return_value = nonzero_reader
    nonzero = repo.iter_selector_protocol_ids(
        start=START.isoformat(), stop=STOP.isoformat(), nonzero=True, fields=[PROTO_FEATURES[0]]
    )
    assert list(nonzero) == [[values[0]]]
    assert f'SUM("{PROTO_FEATURES[0]}")' in client.query.call_args.args[0]
    assert nonzero_reader.closed == 1


def test_protocol_repository_stream_closes_reader_after_iteration_error() -> None:
    class BrokenReader:
        schema = SimpleNamespace(get_field_index=lambda name: 0 if name == "series_id" else -1)

        def __init__(self) -> None:
            self.closed = 0
            self.cancelled = 0

        def __iter__(self) -> Iterator[Any]:
            raise RuntimeError("reader failed")
            yield None

        def close(self) -> None:
            self.closed += 1

        def cancel(self) -> None:
            self.cancelled += 1

    repo = InfluxRepository.__new__(InfluxRepository)
    repo.database = "db"
    reader = BrokenReader()
    client = MagicMock()
    client.query.return_value = reader
    repo._client = client  # type: ignore[attr-defined]
    batches = repo.iter_selector_protocol_ids(start=START.isoformat(), stop=STOP.isoformat())
    with pytest.raises(RuntimeError, match="reader failed"):
        next(batches)
    assert reader.cancelled == 1 and reader.closed == 1


def test_proto_protocol_sort_nulls_none_and_ties_live_first() -> None:
    influx = FakeInflux(["b", "a", "c"], mac=False)
    pg = FakePostgres(profiles=["z"])
    resp = build(influx, pg).page(
        make_request("proto_traffic", sort="protocol", direction="desc", include_silent_profiled=True)
    )
    assert [i.series_id for i in resp.items] == ["z", "c", "b", "a"]
    assert [i.presence for i in resp.items] == ["silent", "live", "live", "live"]


# ---------------------------------------------------------------- failures


def test_influx_failure_propagates_without_fallback() -> None:
    influx = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    influx.fail = True
    with pytest.raises(RuntimeError):
        build(influx, FakePostgres()).page(make_request("mac_traffic"))
    with pytest.raises(RuntimeError):
        build(influx, FakePostgres()).page(make_request("mac_traffic", q="x"))


def test_profile_iterator_closed_on_exhaustion_and_error() -> None:
    pg = FakePostgres(profiles=["aa:00:00:00:00:08"])
    influx = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    build(influx, pg).page(make_request("mac_traffic"))
    assert pg.iterators_closed == 1
    influx2 = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    pg2 = FakePostgres(profiles=["aa:00:00:00:00:08"])
    original = influx2.query_selector_distinct_page

    def flaky(**kw: Any) -> Any:
        if kw.get("allowed_ids") is not None:
            raise RuntimeError("probe failed")
        return original(**kw)

    influx2.query_selector_distinct_page = flaky  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        build(influx2, pg2).page(make_request("mac_traffic"))
    assert pg2.iterators_closed == 1


def test_response_passthrough_fields_and_timestamps() -> None:
    influx = FakeInflux(["aa:00:00:00:00:02"], mac=True)
    req = make_request("mac_traffic", nonzero=True, fields=[])
    resp = build(influx, FakePostgres()).page(req)
    assert resp.start == START and resp.stop == STOP and resp.source == "mac_traffic"
    assert influx.calls[0]["nonzero"] is True
    assert influx.calls[0]["fields"] == []
    assert influx.calls[0]["start"] == START.isoformat()
