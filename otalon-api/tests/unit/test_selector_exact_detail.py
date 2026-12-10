"""Unit tests for exact selected-ID selector detail (synthetic fakes only; no live services)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

import pytest

from otalon_api.api.schemas.timeseries import SelectorDetailRequest, SelectorDetailResponse, SelectorItem
from otalon_api.domain.netcap.models import proto_series_hash
from otalon_api.services import timeseries_service as timeseries_service_module
from otalon_api.services.selector_detail_service import SelectorDetailService
from otalon_api.services.selector_service import SelectorService

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
STOP = START + timedelta(days=1)

SRC_MAC = "aa:00:00:00:00:01"
DST_MAC = "bb:00:00:00:00:02"
PREFIX = f"{SRC_MAC}/{DST_MAC}/0/6/192.168.0.1/192.168.0.2"
TAIL = "Ethernet:IP:TCP"
CONCRETE = f"{PREFIX}/1000/80/{TAIL}"
SIBLING = f"{PREFIX}/2000/80/{TAIL}"
WILDCARD = f"{PREFIX}/*/80/{TAIL}"
RANDOM_KEY = f"{PREFIX}/3000/80/{TAIL}"
OTHER_BASE = f"{PREFIX}/4000/81/{TAIL}"
V6_SRC = "2001:db8::1"
V6_DST = "2001:db8::2"
V6_SRC_ALTERNATE = "2001:0db8:0000:0000:0000:0000:0000:0001"
V6_DST_ALTERNATE = "2001:0db8:0000:0000:0000:0000:0000:0002"
V6_TAIL = "Ethernet:IP/TCP/HTTP"
V6_PREFIX = f"{SRC_MAC}/{DST_MAC}/0/6/{V6_SRC}/{V6_DST}"
V6_CONCRETE = f"{V6_PREFIX}/1000/80/{V6_TAIL}"
V6_ALTERNATE = f"{SRC_MAC}/{DST_MAC}/0/6/{V6_SRC_ALTERNATE}/{V6_DST_ALTERNATE}/1000/80/{V6_TAIL}"

STACK = "Ethernet:IP:UDP"
STACK_HASH = proto_series_hash(STACK)


class FakePage:
    def __init__(self, items: list[str]) -> None:
        self.items = items
        self.total = len(items)


class FakeInflux:
    def __init__(self, raw_ids: list[str] | None = None, live: dict[str, list[str]] | None = None) -> None:
        self.raw_ids = raw_ids or []
        self.live = live or {}
        self.distinct_calls: list[dict[str, Any]] = []
        self.collapsed_calls: list[list[str]] = []
        self.list_calls = 0
        self.collapsed: dict[str, int] = {}

    def list_ids_between(self, **kwargs: Any) -> list[str]:
        self.list_calls += 1
        return list(self.raw_ids)

    def query_selector_distinct_page(self, **kwargs: Any) -> FakePage:
        self.distinct_calls.append(kwargs)
        pool = self.live.get(kwargs["measurement"], [])
        allowed = kwargs.get("allowed_ids")
        items = [i for i in pool if allowed is None or i in allowed]
        if kwargs.get("exclude_multicast_mac"):
            items = [i for i in items if int(i[:2], 16) & 1 == 0]
        return FakePage(items[kwargs["offset"] : kwargs["offset"] + kwargs["limit"]])

    def query_collapsed_port_counts(self, **kwargs: Any) -> dict[str, int]:
        self.collapsed_calls.append(list(kwargs["ids"]))
        return {i: self.collapsed.get(i, 0) for i in kwargs["ids"]}


class Tracker:
    def __init__(self, batches: list[Any]) -> None:
        self.batches = batches
        self.closed = 0

    def __iter__(self) -> Iterator[Any]:
        return self._gen()

    def _gen(self) -> Iterator[Any]:
        try:
            yield from self.batches
        finally:
            self.closed += 1


class FakePostgres:
    def __init__(self) -> None:
        self.identity: dict[tuple[str, str], dict[str, bool]] = {}
        self.flags: dict[tuple[str, str], dict[str, bool]] = {}
        self.groups: list[dict[str, Any]] = []
        self.metadata: list[Any] = []
        self.identity_calls: list[tuple[str, str]] = []
        self.flag_calls: list[tuple[str, list[str]]] = []
        self.scope_calls: list[Any] = []
        self.metadata_calls: list[tuple[Any, Any]] = []
        self.trackers: list[Tracker] = []
        self.fail_identity = False

    def query_selector_exact_identity(self, module: str, series_id: str) -> dict[str, bool]:
        self.identity_calls.append((module, series_id))
        if self.fail_identity:
            raise RuntimeError("synthetic identity failure")
        return self.identity.get((module, series_id), {"has_bounds": False, "has_frequency_profile": False})

    def query_selector_profile_flags(self, module: str, ids: Sequence[str]) -> dict[str, dict[str, bool]]:
        self.flag_calls.append((module, list(ids)))
        return {i: self.flags.get((module, i), {"profiled": False, "has_frequency_profile": False}) for i in ids}

    def query_selector_alarm_scope(self, start: Any, stop: Any, group_ids: Any = None) -> list[dict[str, Any]]:
        self.scope_calls.append(group_ids)
        return self.groups

    def iter_selector_metadata_batches(self, ips: Any = None, macs: Any = None) -> Iterator[Any]:
        self.metadata_calls.append((ips, macs))
        tracker = Tracker(self.metadata)
        self.trackers.append(tracker)
        return iter(tracker)

    def iter_selector_frequency_profiles(self, module: str) -> Iterator[Any]:  # pragma: no cover - forbidden
        raise AssertionError("detail must not stream full profiles")

    def query_bounds(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - forbidden
        raise AssertionError("detail must not read bounds payloads")


class FakeAggregation:
    def __init__(self, groups: dict[str, tuple[list[str], bool]]) -> None:
        self.groups = groups
        self.calls = 0

    def build_wildcard_groups(self, ids: list[str]) -> dict[str, tuple[list[str], bool]]:
        self.calls += 1
        return self.groups


class FakeResolver:
    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = mapping or {}
        self.calls: list[list[str]] = []

    def resolve_many(self, ids: list[str]) -> list[str]:
        self.calls.append(list(ids))
        return [self.mapping.get(i, i) for i in ids]


def _device(dev_id: int, hostname: str | None = None) -> dict[str, Any]:
    return {"id": dev_id, "hostname": hostname, "product_name": None, "device_family": None}


def _iface(iface_id: int, dev_id: int, mac: str | None, ip: str | None) -> dict[str, Any]:
    return {"id": iface_id, "device_id": dev_id, "mac_address": mac, "ipv4_address": ip}


def _make(
    source: str,
    series_id: str,
    *,
    influx: FakeInflux | None = None,
    pg: FakePostgres | None = None,
    groups: dict[str, tuple[list[str], bool]] | None = None,
    resolver: FakeResolver | None = None,
) -> tuple[SelectorDetailService, SelectorDetailRequest, FakeInflux, FakePostgres, FakeAggregation, FakeResolver]:
    influx = influx or FakeInflux()
    pg = pg or FakePostgres()
    agg = FakeAggregation(groups or {})
    res = resolver or FakeResolver()
    settings = SimpleNamespace(netcap_measurement="network_metrics", netcap_id_tag="uci")
    service = SelectorDetailService(influx, pg, settings, agg, res)
    request = SelectorDetailRequest(source=source, series_id=series_id, start=START, stop=STOP)  # type: ignore[arg-type]
    return service, request, influx, pg, agg, res


def _item(result: SelectorDetailResponse | None) -> SelectorItem:
    assert result is not None
    assert isinstance(result.item, SelectorItem)
    return result.item


@pytest.fixture(autouse=True)
def _forbid_page(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("detail must not call page()")

    monkeypatch.setattr(SelectorService, "page", boom)


# ---------------------------------------------------------------------- conn


def test_conn_concrete_remains_concrete_beside_wildcard() -> None:
    influx = FakeInflux(raw_ids=[CONCRETE, SIBLING])
    service, request, influx, pg, agg, _ = _make(
        "conn", CONCRETE, influx=influx, groups={WILDCARD: ([CONCRETE, SIBLING], True)}
    )
    item = _item(service.detail(request))
    assert item.series_id == CONCRETE and item.timeseries_id == CONCRETE
    assert item.is_wildcard is False and item.presence == "live" and item.member_count == 1
    assert influx.collapsed_calls == []
    assert agg.calls == 0
    assert service.detail(request) is not None  # per-request, no cache assumptions
    assert influx.list_calls == 2


def test_conn_ipv6_live_match_normalizes_only_exact_raw_field_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    unrelated_base = f"{SRC_MAC}/cc:00:00:00:00:03/0/6/{V6_SRC_ALTERNATE}/{V6_DST_ALTERNATE}/1000/80/{V6_TAIL}"
    unrelated_protocol = f"{SRC_MAC}/{DST_MAC}/0/6/{V6_SRC_ALTERNATE}/{V6_DST_ALTERNATE}/1000/80/Ethernet:IP/UDP/HTTP"
    same_fields_different_ip = f"{SRC_MAC}/{DST_MAC}/0/6/2001:db8::3/{V6_DST_ALTERNATE}/1000/80/{V6_TAIL}"
    duplicate_hit = V6_ALTERNATE
    influx = FakeInflux(
        raw_ids=[unrelated_base, unrelated_protocol, same_fields_different_ip, V6_ALTERNATE, duplicate_hit]
    )
    normalized: list[str] = []
    normalize = timeseries_service_module.normalize_uci

    def spy(uci: str) -> str:
        normalized.append(uci)
        return normalize(uci)

    monkeypatch.setattr(timeseries_service_module, "normalize_uci", spy)
    service, request, influx, pg, _, _ = _make("conn", V6_CONCRETE, influx=influx)

    result = service.detail(request)

    item = _item(result)
    assert result is not None and result.work_scope == "global_grouping_scan"
    assert item.series_id == V6_CONCRETE and item.timeseries_id == V6_CONCRETE
    assert item.presence == "live" and item.member_count == 1
    assert normalized == [same_fields_different_ip, V6_ALTERNATE]
    assert influx.list_calls == 1
    assert pg.identity_calls == []
    assert pg.flag_calls == [("conn", [V6_CONCRETE])]


def test_conn_does_not_canonicalize_requested_ipv6_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    noncanonical_request = (
        f"{SRC_MAC}/{DST_MAC}/0/6/{V6_SRC_ALTERNATE}/{V6_DST_ALTERNATE}/1000/80/{V6_TAIL}"
    )
    influx = FakeInflux(raw_ids=[V6_CONCRETE])
    normalized: list[str] = []
    normalize = timeseries_service_module.normalize_uci

    def spy(uci: str) -> str:
        normalized.append(uci)
        return normalize(uci)

    monkeypatch.setattr(timeseries_service_module, "normalize_uci", spy)
    service, request, _, pg, _, _ = _make("conn", noncanonical_request, influx=influx)

    assert service.detail(request) is None
    assert normalized == [V6_CONCRETE]
    assert pg.identity_calls == [("conn", noncanonical_request)]


def test_conn_live_match_preserves_missing_terminal_field_padding() -> None:
    short_id = f"{SRC_MAC}/{DST_MAC}/0/6/192.0.2.1"
    padded_identity = f"{short_id}////"
    service, request, influx, pg, _, _ = _make("conn", padded_identity, influx=FakeInflux(raw_ids=[short_id]))

    item = _item(service.detail(request))

    assert item.series_id == padded_identity and item.presence == "live"
    assert influx.list_calls == 1
    assert pg.identity_calls == []


def test_conn_exact_representative_borrows_group_and_one_collapsed_lookup() -> None:
    influx = FakeInflux(raw_ids=[CONCRETE, SIBLING])
    influx.collapsed[WILDCARD] = 7
    service, request, influx, pg, _, _ = _make(
        "conn", WILDCARD, influx=influx, groups={WILDCARD: ([CONCRETE, SIBLING], True)}
    )
    result = service.detail(request)
    item = _item(result)
    assert result is not None and result.work_scope == "global_grouping_scan"
    assert item.series_id == WILDCARD and item.timeseries_id == WILDCARD
    assert item.is_wildcard is True and item.member_count == 2 and item.rule_trained is True
    assert item.collapsed_port_count == 7
    assert influx.collapsed_calls == [[WILDCARD]]
    assert pg.scope_calls == [None]


def test_conn_unknown_same_base_sibling_is_none_even_if_profile_base_agrees() -> None:
    influx = FakeInflux(raw_ids=[CONCRETE])
    pg = FakePostgres()
    pg.flags[("conn", RANDOM_KEY)] = {"profiled": True, "has_frequency_profile": True}
    service, request, *_ = _make("conn", RANDOM_KEY, influx=influx, pg=pg)
    assert service.detail(request) is None
    assert pg.flag_calls == []
    assert pg.identity_calls == [("conn", RANDOM_KEY)]


@pytest.mark.parametrize(
    "identity",
    [
        {"has_bounds": True, "has_frequency_profile": False},
        {"has_bounds": False, "has_frequency_profile": True},
    ],
)
def test_conn_off_page_silent_known_by_exact_identity(identity: dict[str, bool]) -> None:
    pg = FakePostgres()
    pg.identity[("conn", OTHER_BASE)] = identity
    pg.flags[("conn", OTHER_BASE)] = {"profiled": True, "has_frequency_profile": identity["has_frequency_profile"]}
    service, request, influx, pg, _, _ = _make("conn", OTHER_BASE, pg=pg)
    result = service.detail(request)
    item = _item(result)
    assert item.presence == "silent" and item.member_count == 1 and item.rule_trained is False
    assert item.profiled is True and item.has_frequency_profile is identity["has_frequency_profile"]
    assert item.collapsed_port_count is None and item.series_id == OTHER_BASE
    assert influx.collapsed_calls == []


def test_conn_known_via_loaded_first50_alarm_member_and_state() -> None:
    pg = FakePostgres()
    pg.groups = [{"id": "g1", "series_ids": [OTHER_BASE]}]
    service, request, *_ = _make("conn", OTHER_BASE, pg=pg)
    item = _item(service.detail(request))
    assert item.presence == "silent" and item.state == "anomaly"
    assert pg.scope_calls == [None]


def test_conn_group51_member_is_unknown() -> None:
    pg = FakePostgres()  # query_selector_alarm_scope returns only the loaded first-50 groups
    pg.groups = [{"id": "g1", "series_ids": [CONCRETE]}]
    service, request, *_ = _make("conn", OTHER_BASE, pg=pg)
    assert service.detail(request) is None


def test_conn_errors_propagate() -> None:
    pg = FakePostgres()
    pg.fail_identity = True
    service, request, *_ = _make("conn", OTHER_BASE, pg=pg)
    with pytest.raises(RuntimeError):
        service.detail(request)


def test_conn_label_resolution_closes_iterator() -> None:
    pg = FakePostgres()
    pg.metadata = [([_device(1, "host-a")], {1: [_iface(1, 1, SRC_MAC, "192.168.0.1")]})]
    service, request, *_ = _make("conn", CONCRETE, influx=FakeInflux(raw_ids=[CONCRETE]), pg=pg)
    item = _item(service.detail(request))
    assert item.source_label == "host-a"
    assert all(t.closed == 1 for t in pg.trackers) and pg.trackers


# ----------------------------------------------------------------------- MAC


def test_mac_live_exact_allowed_read_and_enrichment() -> None:
    mac = "aa:00:00:00:00:10"
    influx = FakeInflux(live={"mac_traffic": [mac, "aa:00:00:00:00:11"]})
    pg = FakePostgres()
    pg.metadata = [
        (
            [_device(1, "h1"), _device(2, "h2")],
            {1: [_iface(1, 1, mac.upper(), "192.168.0.9")], 2: [_iface(2, 2, mac, "192.168.0.8")]},
        )
    ]
    pg.flags[("mac_traffic", mac)] = {"profiled": True, "has_frequency_profile": False}
    service, request, influx, pg, *_ = _make("mac_traffic", mac, influx=influx, pg=pg)
    result = service.detail(request)
    item = _item(result)
    assert result is not None and result.work_scope == "database_page"
    assert item.presence == "live" and item.series_id == mac and item.timeseries_id == mac
    assert item.name == "h1" and item.ip == "192.168.0.9" and item.display_label == "h1"
    assert item.profiled is True and item.has_frequency_profile is False
    call = influx.distinct_calls[0]
    assert call["allowed_ids"] == [mac] and call["limit"] == 1 and call["offset"] == 0
    assert call["exclude_multicast_mac"] is True
    assert len(influx.distinct_calls) == 1
    assert all(t.closed == 1 for t in pg.trackers)


def test_mac_silent_known_has_null_name_ip_and_no_traffic() -> None:
    mac = "aa:00:00:00:00:20"
    pg = FakePostgres()
    pg.identity[("mac_traffic", mac)] = {"has_bounds": False, "has_frequency_profile": True}
    pg.flags[("mac_traffic", mac)] = {"profiled": True, "has_frequency_profile": True}
    pg.metadata = [([_device(1, "h")], {1: [_iface(1, 1, mac, "192.168.0.7")]})]
    service, request, *_ = _make("mac_traffic", mac, pg=pg)
    item = _item(service.detail(request))
    assert item.presence == "silent" and item.name is None and item.ip is None
    assert item.display_label == mac and item.has_frequency_profile is True


def test_mac_inventory_known_case_insensitive_without_fabricating_traffic() -> None:
    mac = "AA:00:00:00:00:30"
    pg = FakePostgres()
    pg.metadata = [([_device(1, "h")], {1: [_iface(1, 1, "aa:00:00:00:00:99", None), _iface(2, 1, mac.lower(), None)]})]
    service, request, *_ = _make("mac_traffic", mac, pg=pg)
    item = _item(service.detail(request))
    assert item.presence == "silent" and item.series_id == mac
    assert item.name is None and item.ip is None
    assert all(t.closed == 1 for t in pg.trackers)


def test_mac_unknown_random_returns_none_and_closes_iterator() -> None:
    pg = FakePostgres()
    pg.metadata = [([_device(1, "h")], {1: [_iface(1, 1, "aa:00:00:00:00:99", None)]})]
    service, request, *_ = _make("mac_traffic", "aa:00:00:00:00:77", pg=pg)
    assert service.detail(request) is None
    assert pg.trackers and all(t.closed == 1 for t in pg.trackers)


def test_mac_alarm_member_eligible_and_anomaly_state() -> None:
    mac = "aa:00:00:00:00:40"
    pg = FakePostgres()
    pg.groups = [{"id": "g1", "series_ids": [mac.upper()], "enrichment": {}}]
    service, request, *_ = _make("mac_traffic", mac, pg=pg)
    item = _item(service.detail(request))
    assert item.presence == "silent" and item.state == "anomaly"


@pytest.mark.parametrize("mac", ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff"])
def test_mac_multicast_and_broadcast_excluded(mac: str) -> None:
    pg = FakePostgres()
    pg.identity[("mac_traffic", mac)] = {"has_bounds": True, "has_frequency_profile": True}
    service, request, influx, pg, *_ = _make("mac_traffic", mac, pg=pg)
    assert service.detail(request) is None
    assert influx.distinct_calls == []


def test_mac_live_query_error_propagates() -> None:
    class Boom(FakeInflux):
        def query_selector_distinct_page(self, **kwargs: Any) -> FakePage:
            raise RuntimeError("synthetic influx failure")

    service, request, *_ = _make("mac_traffic", "aa:00:00:00:00:50", influx=Boom())
    with pytest.raises(RuntimeError):
        service.detail(request)


# ---------------------------------------------------------------------- proto


def test_proto_live_numeric_keeps_numeric_identity_and_resolves_label() -> None:
    influx = FakeInflux(live={"proto_traffic": [STACK_HASH]})
    resolver = FakeResolver({STACK_HASH: STACK})
    service, request, influx, pg, _, _ = _make("proto_traffic", STACK_HASH, influx=influx, resolver=resolver)
    result = service.detail(request)
    item = _item(result)
    assert result is not None and result.work_scope == "database_page"
    assert item.series_id == STACK_HASH and item.timeseries_id == STACK_HASH
    assert item.protocol == STACK and item.display_label == STACK and item.presence == "live"
    assert influx.distinct_calls[0]["allowed_ids"] == [STACK_HASH]
    assert influx.distinct_calls[0]["limit"] == 1
    assert "exclude_multicast_mac" not in influx.distinct_calls[0]


def test_proto_plaintext_not_live_just_because_hash_resolves_to_it() -> None:
    influx = FakeInflux(live={"proto_traffic": [STACK_HASH]})
    resolver = FakeResolver({STACK_HASH: STACK})
    service, request, *_ = _make("proto_traffic", STACK, influx=influx, resolver=resolver)
    assert service.detail(request) is None


def test_proto_unknown_resolver_echo_is_not_proof() -> None:
    service, request, *_ = _make("proto_traffic", "424242")
    assert service.detail(request) is None


def test_proto_silent_known_numeric_uses_vocabulary_and_discloses_scan() -> None:
    influx = FakeInflux(live={"proto_traffic": ["999999"]})
    resolver = FakeResolver({"999999": "Ethernet:IP:ICMP"})
    pg = FakePostgres()
    pg.identity[("proto_traffic", STACK_HASH)] = {"has_bounds": False, "has_frequency_profile": True}
    service, request, influx, pg, _, _ = _make("proto_traffic", STACK_HASH, influx=influx, pg=pg, resolver=resolver)
    result = service.detail(request)
    item = _item(result)
    assert result is not None and result.work_scope == "global_metadata_scan"
    assert item.presence == "silent" and item.series_id == STACK_HASH
    assert item.protocol == proto_label_for(STACK_HASH)
    assert all(c["limit"] <= 250 for c in influx.distinct_calls)


def proto_label_for(series_id: str) -> str:
    from otalon_api.services.selector_identity import proto_comparison_key

    return proto_comparison_key(series_id, [])


def test_proto_silent_plaintext_exact_identity_raw_fallback() -> None:
    pg = FakePostgres()
    pg.identity[("proto_traffic", "Custom:Stack")] = {"has_bounds": True, "has_frequency_profile": False}
    pg.flags[("proto_traffic", "Custom:Stack")] = {"profiled": True, "has_frequency_profile": False}
    service, request, influx, pg, _, _ = _make("proto_traffic", "Custom:Stack", pg=pg)
    result = service.detail(request)
    item = _item(result)
    assert result is not None and result.work_scope == "database_page"
    assert item.protocol == "Custom:Stack" and item.series_id == "Custom:Stack"
    assert item.profiled is True and item.has_frequency_profile is False
    assert influx.distinct_calls[0]["allowed_ids"] == ["Custom:Stack"]


def test_proto_eligible_alarm_member_and_resolved_protocol_state() -> None:
    resolver = FakeResolver({STACK_HASH: STACK})
    pg = FakePostgres()
    pg.groups = [{"id": "g1", "series_ids": [STACK_HASH], "protocols": []}]
    service, request, *_ = _make("proto_traffic", STACK_HASH, pg=pg, resolver=resolver)
    item = _item(service.detail(request))
    assert item.presence == "silent" and item.state == "anomaly"
    assert pg.scope_calls == [None]


# ---------------------------------------------------------------- adapter seam


def test_selector_service_detail_delegates() -> None:
    settings = SimpleNamespace(netcap_measurement="network_metrics", netcap_id_tag="uci")
    service = SelectorService(FakeInflux(), FakePostgres(), settings, FakeAggregation({}), FakeResolver())  # type: ignore[arg-type]
    request = SelectorDetailRequest(source="conn", series_id=OTHER_BASE, start=START, stop=STOP)
    assert service.detail(request) is None


# ------------------------------------- selected-protocol resolved-label eligibility


def test_numeric_selected_identity_known_from_loaded_plaintext_protocol_label() -> None:
    label = "Ethernet:LLDP"
    selected = proto_series_hash(label)
    postgres = FakePostgres()
    postgres.groups = [{"id": "g1", "series_ids": [label], "protocols": [label]}]
    resolver = FakeResolver({selected: label})
    service, request, influx, pg, _, resolver = _make("proto_traffic", selected, pg=postgres, resolver=resolver)
    result = service.detail(request)
    item = _item(result)
    assert item.series_id == selected and item.timeseries_id == selected
    assert item.protocol == label
    assert item.presence == "silent" and item.state == "anomaly"
    assert result is not None and result.work_scope == "global_metadata_scan"
    assert pg.identity_calls == [("proto_traffic", selected)]
    assert resolver.calls == [[selected]]
    assert [c["allowed_ids"] for c in influx.distinct_calls][0] == [selected]


def test_numeric_resolver_label_echo_without_eligible_source_remains_unknown() -> None:
    label = "Ethernet:LLDP"
    selected = proto_series_hash(label)
    resolver = FakeResolver({selected: label})
    service, request, _, pg, _, resolver = _make("proto_traffic", selected, resolver=resolver)
    assert service.detail(request) is None
    assert pg.identity_calls == [("proto_traffic", selected)]
    assert resolver.calls == [[selected]]


def test_numeric_resolver_label_absent_from_loaded_groups_remains_unknown() -> None:
    label = "Ethernet:LLDP"
    selected = proto_series_hash(label)
    postgres = FakePostgres()
    postgres.groups = [{"id": "g1", "series_ids": ["Ethernet:ARP"], "protocols": ["Ethernet:ARP"]}]
    service, request, *_ = _make("proto_traffic", selected, pg=postgres, resolver=FakeResolver({selected: label}))
    assert service.detail(request) is None
