"""Direct unit tests for selector identity and metadata helpers (synthetic data only)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

import pytest

from otalon_api.api.schemas.timeseries import SelectorItem
from otalon_api.domain.netcap.models import proto_series_hash
from otalon_api.services.selector_identity import (
    WELL_KNOWN_PROTOCOL_STACKS,
    conn_item,
    is_broadcast_or_multicast_mac,
    mac_item,
    proto_comparison_key,
    proto_item,
    proto_label_from_series_id,
)
from otalon_api.services.selector_metadata import SelectorMetadata

Batch = tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]]]


def _device(
    dev_id: int,
    hostname: str | None = None,
    product: str | None = None,
    family: str | None = None,
) -> dict[str, Any]:
    return {"id": dev_id, "hostname": hostname, "product_name": product, "device_family": family}


def _iface(iface_id: int, dev_id: int, mac: str | None, ip: str | None) -> dict[str, Any]:
    return {"id": iface_id, "device_id": dev_id, "mac_address": mac, "ipv4_address": ip}


def _root_batch() -> Batch:
    return (
        [
            _device(1, None, "Synthetic product", None),
            _device(2, "later-host", None, None),
        ],
        {
            1: [
                _iface(10, 1, " AA:00:00:00:00:01 ", "192.0.2.1"),
                _iface(11, 1, "aa:00:00:00:00:02", "192.0.2.2"),
            ],
            2: [_iface(20, 2, "aa:00:00:00:00:01", "192.0.2.1")],
        },
    )


class FakeRepo:
    """Typed repository fake recording calls and generator closure."""

    def __init__(self, batches: Sequence[Batch], fail_after: int | None = None) -> None:
        self.batches = list(batches)
        self.fail_after = fail_after
        self.calls: list[tuple[list[str] | None, list[str] | None]] = []
        self.closed = 0
        self.yielded = 0

    def iter_selector_metadata_batches(
        self,
        ips: Sequence[str] | None = None,
        macs: Sequence[str] | None = None,
    ) -> Iterator[Batch]:
        self.calls.append((None if ips is None else list(ips), None if macs is None else list(macs)))
        return self._gen()

    def _gen(self) -> Iterator[Batch]:
        try:
            for batch in self.batches:
                if self.fail_after is not None and self.yielded >= self.fail_after:
                    raise RuntimeError("synthetic iteration failure")
                self.yielded += 1
                yield batch
        finally:
            self.closed += 1


# ---- connection rows -------------------------------------------------------------


def test_conn_item_full_key_and_flags() -> None:
    key = "aa:00:00:00:00:01/bb:00:00:00:00:02/x/y/192.0.2.1/192.0.2.2/1234/80/Ethernet:IPv4:TCP"
    item = conn_item(key, profiled=True, has_frequency_profile=False)
    assert isinstance(item, SelectorItem)
    assert item.module == "conn"
    assert item.series_id == key and item.timeseries_id == key
    assert item.series_display == key and item.display_label == key
    assert item.source_ip == "192.0.2.1" and item.destination_ip == "192.0.2.2"
    assert item.source_mac == "aa:00:00:00:00:01" and item.destination_mac == "bb:00:00:00:00:02"
    assert item.source_label == "192.0.2.1" and item.destination_label == "192.0.2.2"
    assert item.protocol == "TCP" and item.port == "80"
    assert item.is_wildcard is False
    assert item.profiled is True and item.has_frequency_profile is False
    assert item.presence == "live" and item.state == "normal"
    assert item.member_count == 1 and item.rule_trained is True
    assert item.collapsed_port_count is None
    assert item.name is None and item.ip is None


def test_conn_item_wildcards_and_supplied_labels() -> None:
    key = "aa/bb/x/y//192.0.2.2/*/*/"
    item = conn_item(
        key,
        presence="silent",
        profiled=False,
        has_frequency_profile=True,
        state="anomaly",
        member_count=3,
        rule_trained=False,
        collapsed_port_count=4,
        source_label="Src",
    )
    assert item.is_wildcard is True
    assert item.port is None
    assert item.protocol == "Unknown"
    assert item.source_ip is None and item.source_mac == "aa"
    assert item.source_label == "Src"
    assert item.destination_label == "192.0.2.2"
    assert (item.presence, item.state, item.member_count, item.collapsed_port_count) == ("silent", "anomaly", 3, 4)
    assert item.rule_trained is False and item.profiled is False and item.has_frequency_profile is True


def test_conn_item_empty_and_malformed_keys() -> None:
    empty = conn_item("", profiled=False, has_frequency_profile=False)
    assert empty.series_id == "" and empty.display_label == ""
    assert empty.source_ip is None and empty.source_mac is None
    assert empty.source_label == "" and empty.destination_label == ""
    assert empty.protocol == "Unknown" and empty.port is None and empty.is_wildcard is False

    short = conn_item("aa/bb", profiled=True, has_frequency_profile=True)
    assert short.source_label == "aa" and short.destination_label == "bb"
    assert short.protocol == "Unknown"


def test_conn_item_extra_slash_uses_ninth_field_only() -> None:
    key = "a/b/c/d/1.1.1.1/2.2.2.2/1/2/Ethernet:UDP/extra:Ignored"
    item = conn_item(key, profiled=True, has_frequency_profile=True)
    assert item.protocol == "UDP"
    assert item.series_id == key


def test_conn_item_protocol_trailing_colon_and_string_port() -> None:
    item = conn_item("a/b/c/d/1.1.1.1/2.2.2.2/p/https/Ethernet:IPv4:", profiled=True, has_frequency_profile=True)
    assert item.protocol == "IPv4"
    assert item.port == "https"
    assert item.is_wildcard is False
    assert conn_item("a/b/c/d/e/f/g/h/::", profiled=True, has_frequency_profile=True).protocol == "Unknown"


# ---- MAC rows -------------------------------------------------------------------


def test_mac_item_projection() -> None:
    plain = mac_item("AA:BB:CC:00:00:01", profiled=True, has_frequency_profile=True)
    assert plain.module == "mac_traffic"
    assert plain.series_id == "AA:BB:CC:00:00:01" == plain.timeseries_id
    assert plain.series_display == "AA:BB:CC:00:00:01" and plain.display_label == "AA:BB:CC:00:00:01"
    assert plain.name is None and plain.ip is None
    assert plain.is_wildcard is False and plain.member_count == 1 and plain.rule_trained is False
    assert plain.collapsed_port_count is None
    assert plain.protocol is None and plain.port is None
    assert plain.source_ip is None and plain.destination_mac is None
    named = mac_item(
        "aa:00:00:00:00:01",
        presence="silent",
        profiled=False,
        has_frequency_profile=False,
        state="anomaly",
        name="host",
        ip="192.0.2.1",
    )
    assert named.display_label == "host" and named.series_display == "aa:00:00:00:00:01"
    assert (named.name, named.ip, named.presence, named.state) == ("host", "192.0.2.1", "silent", "anomaly")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ff:ff:ff:ff:ff:ff", True),
        ("FF-FF-FF-FF-FF-FF", True),
        ("01:00:5e:00:00:01", True),
        ("33:33:00:00:00:01", True),
        ("00:11:22:33:44:55", False),
        ("02:00:00:00:00:01", False),
        ("", False),
        ("zz:zz", False),
        ("f", True),
        ("1", True),
        ("1g", True),
        ("0:1", True),
        ("0", False),
        ("3x", True),
    ],
)
def test_is_broadcast_or_multicast_mac(raw: str, expected: bool) -> None:
    assert is_broadcast_or_multicast_mac(raw) is expected


# ---- proto rows -----------------------------------------------------------------


def test_proto_item_keeps_raw_identity() -> None:
    stack = "Ethernet:IPv4:TCP"
    numeric = proto_series_hash(stack)
    hashed = proto_item(numeric, stack, profiled=True, has_frequency_profile=True)
    plain = proto_item(stack, stack, profiled=False, has_frequency_profile=False, presence="silent", state="anomaly")
    assert hashed.series_id == numeric == hashed.timeseries_id
    assert hashed.series_display == stack == hashed.display_label == hashed.protocol
    assert plain.series_id == stack and plain.series_id != hashed.series_id
    assert plain.presence == "silent" and plain.state == "anomaly"
    for item in (hashed, plain):
        assert item.module == "proto_traffic"
        assert item.member_count == 1 and item.is_wildcard is False and item.rule_trained is False
        assert item.source_ip is None and item.port is None and item.name is None and item.ip is None
        assert item.collapsed_port_count is None


def test_proto_label_candidates_first_match_and_filters() -> None:
    stack = "Synthetic:Stack:One"
    numeric = proto_series_hash(stack)
    assert proto_label_from_series_id(numeric, ["", numeric, "other", stack]) == stack
    assert proto_label_from_series_id(numeric, []) == numeric
    assert proto_label_from_series_id(stack, [stack]) == stack
    assert proto_label_from_series_id("", [stack]) == ""
    assert proto_comparison_key(numeric, [stack]) == stack
    assert proto_comparison_key(stack, [stack]) == stack


def test_proto_label_well_known_fallback_and_unknown() -> None:
    known = WELL_KNOWN_PROTOCOL_STACKS[3]
    assert known == "Ethernet:IPv4:TCP"
    for stack in WELL_KNOWN_PROTOCOL_STACKS:
        assert proto_label_from_series_id(proto_series_hash(stack), []) == stack
    assert proto_label_from_series_id("123456789", ["unrelated"]) == "123456789"
    assert proto_label_from_series_id("12a", [known]) == "12a"


def test_proto_label_candidate_precedes_well_known() -> None:
    known = "Ethernet:ARP"
    numeric = proto_series_hash(known)
    assert proto_label_from_series_id(numeric, [known]) == known
    assert proto_label_from_series_id(numeric, ["Not:Matching"]) == known


# ---- metadata -------------------------------------------------------------------


def test_metadata_root_tuple_endpoint_semantics() -> None:
    repo = FakeRepo([_root_batch()])
    lookup = SelectorMetadata(repo).resolve(
        ips=["192.0.2.1", "192.0.2.2"], macs=["aa:00:00:00:00:01", "aa:00:00:00:00:02"]
    )
    assert lookup.endpoint_label("192.0.2.1", "aa:00:00:00:00:01") == "192.0.2.1"
    assert lookup.name_for_endpoint("192.0.2.1", "aa:00:00:00:00:01") == "Synthetic product"
    assert lookup.mac_enrichment("aa:00:00:00:00:01") == ("later-host", "192.0.2.1")
    assert lookup.mac_enrichment("aa:00:00:00:00:02") == ("Synthetic product", "192.0.2.2")
    assert lookup.mac_enrichment("AA:00:00:00:00:02") == ("Synthetic product", "192.0.2.2")
    assert lookup.mac_enrichment(" aa:00:00:00:00:01 ") == (None, None)
    assert repo.closed == 1 and len(repo.calls) == 1


def test_metadata_enrichment_does_not_trim() -> None:
    repo = FakeRepo([_root_batch()])
    lookup = SelectorMetadata(repo).resolve(macs=["aa:00:00:00:00:01"])
    assert lookup.mac_enrichment("aa:00:00:00:00:01") == ("later-host", "192.0.2.1")
    assert lookup.endpoint_label(None, "aa:00:00:00:00:01") == "aa:00:00:00:00:01"
    assert lookup.name_for_endpoint(None, " AA:00:00:00:00:01 ") == "Synthetic product"


def test_metadata_unseen_and_unrelated_keys() -> None:
    repo = FakeRepo([_root_batch()])
    lookup = SelectorMetadata(repo).resolve(ips=["192.0.2.99"], macs=["aa:00:00:00:00:99"])
    assert lookup.endpoint_label("192.0.2.99", None) == "192.0.2.99"
    assert lookup.endpoint_label("192.0.2.2", None) == "192.0.2.2"
    assert lookup.name_for_endpoint("192.0.2.2", "aa:00:00:00:00:02") is None
    assert lookup.mac_enrichment("aa:00:00:00:00:02") == (None, None)
    assert lookup.mac_enrichment("aa:00:00:00:00:99") == (None, None)
    assert lookup.endpoint_label(None, None) == ""
    assert repo.closed == 1


def test_metadata_blank_host_first_winner_and_precedence() -> None:
    batch: Batch = (
        [_device(1, "", None, None), _device(2, "named", None, None)],
        {
            1: [_iface(1, 1, "aa:00:00:00:00:0a", "192.0.2.10")],
            2: [_iface(2, 2, "aa:00:00:00:00:0a", "192.0.2.10"), _iface(3, 2, "aa:00:00:00:00:0b", "192.0.2.11")],
        },
    )
    lookup = SelectorMetadata(FakeRepo([batch])).resolve(
        ips=["192.0.2.10", "192.0.2.11"], macs=["aa:00:00:00:00:0a", "aa:00:00:00:00:0b"]
    )
    assert lookup.endpoint_label("192.0.2.10", "aa:00:00:00:00:0a") == "192.0.2.10"
    # The IP winner has a blank hostname (not skipped), so the MAC winner supplies the label.
    assert lookup.endpoint_label("192.0.2.10", "aa:00:00:00:00:0b") == "named"
    assert lookup.endpoint_label("192.0.2.11", "aa:00:00:00:00:0a") == "named"
    assert lookup.endpoint_label(None, "aa:00:00:00:00:0b") == "named"
    assert lookup.name_for_endpoint("192.0.2.10", "aa:00:00:00:00:0b") == "named"
    assert lookup.mac_enrichment("aa:00:00:00:00:0a") == (None, "192.0.2.10")


def test_metadata_first_winner_across_batches_and_secondary_interfaces() -> None:
    first: Batch = (
        [_device(1, "alpha", None, None)],
        {1: [_iface(1, 1, "aa:00:00:00:00:01", "192.0.2.1"), _iface(2, 1, "aa:00:00:00:00:03", None)]},
    )
    second: Batch = (
        [_device(2, "beta", None, None)],
        {2: [_iface(3, 2, "aa:00:00:00:00:03", "192.0.2.3"), _iface(4, 2, "aa:00:00:00:00:01", "192.0.2.1")]},
    )
    repo = FakeRepo([first, second])
    lookup = SelectorMetadata(repo).resolve(
        ips=["192.0.2.1", "192.0.2.3"], macs=["aa:00:00:00:00:01", "aa:00:00:00:00:03"]
    )
    assert lookup.endpoint_label("192.0.2.1", None) == "alpha"
    assert lookup.endpoint_label("192.0.2.3", None) == "beta"
    assert lookup.mac_enrichment("aa:00:00:00:00:03") == ("alpha", None)
    assert lookup.mac_enrichment("aa:00:00:00:00:01") == ("alpha", "192.0.2.1")
    assert repo.closed == 1


def test_metadata_family_and_product_precedence() -> None:
    batch: Batch = (
        [_device(1, None, None, "Family"), _device(2, None, "Prod", "Family2")],
        {1: [_iface(1, 1, "aa:00:00:00:00:01", "192.0.2.1")], 2: [_iface(2, 2, "aa:00:00:00:00:02", "192.0.2.2")]},
    )
    lookup = SelectorMetadata(FakeRepo([batch])).resolve(
        ips=["192.0.2.1", "192.0.2.2"], macs=["aa:00:00:00:00:01", "aa:00:00:00:00:02"]
    )
    assert lookup.name_for_endpoint("192.0.2.1", None) == "Family"
    assert lookup.name_for_endpoint("192.0.2.2", None) == "Prod"
    assert lookup.endpoint_label("192.0.2.2", None) == "192.0.2.2"


def test_metadata_empty_requests_do_not_call_repository() -> None:
    repo = FakeRepo([_root_batch()])
    lookup = SelectorMetadata(repo).resolve()
    assert repo.calls == []
    assert lookup.endpoint_label("192.0.2.1", None) == "192.0.2.1"
    assert lookup.mac_enrichment("aa:00:00:00:00:01") == (None, None)
    SelectorMetadata(repo).resolve(ips=["", "  "], macs=[""])
    assert repo.calls == []


def test_metadata_key_limits() -> None:
    repo = FakeRepo([_root_batch()])
    ips = [f"192.0.2.{i}" for i in range(250)]
    macs = [f"aa:00:00:00:{i // 256:02x}:{i % 256:02x}" for i in range(250)]
    SelectorMetadata(repo).resolve(ips=ips, macs=macs)
    assert len(repo.calls) == 1
    assert repo.closed == 1
    with pytest.raises(ValueError):
        SelectorMetadata(repo).resolve(ips=[*ips, "192.0.2.250"])
    with pytest.raises(ValueError):
        SelectorMetadata(repo).resolve(macs=[*macs, "aa:00:00:00:ff:ff"])
    assert len(repo.calls) == 1


def test_metadata_passes_requested_filters_only() -> None:
    repo = FakeRepo([])
    SelectorMetadata(repo).resolve(ips=[" 192.0.2.1 "], macs=["AA:00:00:00:00:01"])
    ips, macs = repo.calls[0]
    assert ips == ["192.0.2.1"]
    assert macs == ["aa:00:00:00:00:01"]
    assert repo.closed == 1


def test_metadata_early_completion_closes_iterator() -> None:
    first = _root_batch()
    extra: Batch = ([_device(3, "never", None, None)], {3: [_iface(30, 3, "aa:00:00:00:00:01", "192.0.2.1")]})
    repo = FakeRepo([first, extra])
    lookup = SelectorMetadata(repo).resolve(ips=["192.0.2.1"], macs=["aa:00:00:00:00:01"])
    assert repo.closed == 1
    assert lookup.mac_enrichment("aa:00:00:00:00:01") == ("later-host", "192.0.2.1")
    assert lookup.endpoint_label("192.0.2.1", None) == "192.0.2.1"


def test_metadata_iteration_error_propagates_and_closes() -> None:
    repo = FakeRepo([_root_batch(), _root_batch()], fail_after=1)
    with pytest.raises(RuntimeError, match="synthetic iteration failure"):
        SelectorMetadata(repo).resolve(ips=["192.0.2.1"], macs=["aa:00:00:00:00:77"])
    assert repo.closed == 1


def test_metadata_no_cache_between_resolves() -> None:
    repo = FakeRepo([_root_batch()])
    service = SelectorMetadata(repo)
    first = service.resolve(macs=["aa:00:00:00:00:02"])
    repo.batches = []
    second = service.resolve(macs=["aa:00:00:00:00:02"])
    assert first.mac_enrichment("aa:00:00:00:00:02") == ("Synthetic product", "192.0.2.2")
    assert second.mac_enrichment("aa:00:00:00:00:02") == (None, None)
    assert len(repo.calls) == 2 and repo.closed == 2
    # Lookups hold only requested keys: nothing about other MACs is retained.
    assert first.mac_enrichment("aa:00:00:00:00:01") == (None, None)
