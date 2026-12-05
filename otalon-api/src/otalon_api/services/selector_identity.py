"""Source-equivalent selector row builders and identity helpers.

These helpers mirror the UI parsing semantics (``parseUciToConnection`` and
``protoLabelFromSeriesId``) so selector rows keep raw identities while the
projected display fields match what the UI derives.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from otalon_api.api.schemas.timeseries import SelectorItem, SelectorPresence, SelectorState
from otalon_api.domain.netcap.models import proto_series_hash

_UCI_SEGMENTS = 9
_NON_HEX = re.compile(r"[^0-9a-f]")
_DIGITS = re.compile(r"[0-9]+")

# Mirrors WELL_KNOWN_PROTOCOL_STACKS in otalon-ui/app/utils/protoHash.ts.
WELL_KNOWN_PROTOCOL_STACKS: tuple[str, ...] = (
    "Ethernet:ARP",
    "Ethernet:IPv4:ICMP",
    "Ethernet:IPv4:IGMPv3",
    "Ethernet:IPv4:TCP",
    "Ethernet:IPv4:TCP:HTTPRequest",
    "Ethernet:IPv4:TCP:HTTPResponse",
    "Ethernet:IPv4:TCP:OPC-UA",
    "Ethernet:IPv4:TCP:SSH",
    "Ethernet:IPv4:UDP",
    "Ethernet:IPv4:UDP:DNS",
    "Ethernet:IPv4:UDP:PROFINET_DCE_RPC",
    "Ethernet:IPv6:ICMPv6",
    "Ethernet:IPv6:UDP",
    "Ethernet:IPv6:UDP:DNS",
    "Ethernet:LLDP",
    "Ethernet:PROFINET_RT",
    "Ethernet:PROFINET_RT:PROFINET_RT_DCP",
    "Ethernet:PROFINET_RT:PROFINET_RT_IO",
    "Ethernet:PROFINET_RT:PROFINET_RT_PTCP",
    "Ethernet:VLAN:PROFINET_RT",
    "Ethernet:VLAN:PROFINET_RT:PROFINET_RT_DCP",
    "Ethernet:VLAN:PROFINET_RT:PROFINET_RT_IO",
)


def _is_digits(value: str) -> bool:
    """Return True when *value* is non-empty ASCII digits only."""
    return bool(value) and value.isascii() and _DIGITS.fullmatch(value) is not None


def conn_item(
    series_id: str,
    *,
    presence: SelectorPresence = "live",
    profiled: bool,
    has_frequency_profile: bool,
    state: SelectorState = "normal",
    member_count: int = 1,
    rule_trained: bool = True,
    collapsed_port_count: int | None = None,
    source_label: str | None = None,
    destination_label: str | None = None,
) -> SelectorItem:
    """Build a connection selector row from a raw connection key."""
    parts = series_id.split("/")
    while len(parts) < _UCI_SEGMENTS:
        parts.append("")
    src_mac, dst_mac = parts[0], parts[1]
    src_ip, dst_ip = parts[4], parts[5]
    src_port, dst_port = parts[6], parts[7]
    protocol_parts = [p for p in parts[8].split(":") if p]
    protocol = protocol_parts[-1] if protocol_parts else "Unknown"
    return SelectorItem(
        module="conn",
        series_id=series_id,
        timeseries_id=series_id,
        series_display=series_id,
        display_label=series_id,
        presence=presence,
        profiled=profiled,
        has_frequency_profile=has_frequency_profile,
        state=state,
        is_wildcard=src_port == "*" or dst_port == "*",
        member_count=member_count,
        collapsed_port_count=collapsed_port_count,
        rule_trained=rule_trained,
        source_ip=src_ip or None,
        source_mac=src_mac or None,
        destination_ip=dst_ip or None,
        destination_mac=dst_mac or None,
        source_label=source_label if source_label is not None else (src_ip or src_mac),
        destination_label=destination_label if destination_label is not None else (dst_ip or dst_mac),
        protocol=protocol,
        port=dst_port if dst_port and dst_port != "*" else None,
        name=None,
        ip=None,
    )


def mac_item(
    series_id: str,
    *,
    presence: SelectorPresence = "live",
    profiled: bool,
    has_frequency_profile: bool,
    state: SelectorState = "normal",
    name: str | None = None,
    ip: str | None = None,
) -> SelectorItem:
    """Build a MAC selector row keeping the raw MAC identity."""
    return SelectorItem(
        module="mac_traffic",
        series_id=series_id,
        timeseries_id=series_id,
        series_display=series_id,
        display_label=name or series_id,
        presence=presence,
        profiled=profiled,
        has_frequency_profile=has_frequency_profile,
        state=state,
        is_wildcard=False,
        member_count=1,
        collapsed_port_count=None,
        rule_trained=False,
        source_ip=None,
        source_mac=None,
        destination_ip=None,
        destination_mac=None,
        source_label=None,
        destination_label=None,
        protocol=None,
        port=None,
        name=name,
        ip=ip,
    )


def proto_item(
    series_id: str,
    protocol: str,
    *,
    presence: SelectorPresence = "live",
    profiled: bool,
    has_frequency_profile: bool,
    state: SelectorState = "normal",
) -> SelectorItem:
    """Build a protocol selector row; *protocol* is the resolved full stack or raw key."""
    return SelectorItem(
        module="proto_traffic",
        series_id=series_id,
        timeseries_id=series_id,
        series_display=protocol,
        display_label=protocol,
        presence=presence,
        profiled=profiled,
        has_frequency_profile=has_frequency_profile,
        state=state,
        is_wildcard=False,
        member_count=1,
        collapsed_port_count=None,
        rule_trained=False,
        source_ip=None,
        source_mac=None,
        destination_ip=None,
        destination_mac=None,
        source_label=None,
        destination_label=None,
        protocol=protocol,
        port=None,
        name=None,
        ip=None,
    )


def is_broadcast_or_multicast_mac(raw: str) -> bool:
    """Return True for broadcast or multicast MACs using the UI page's lenient parsing."""
    hex_chars = _NON_HEX.sub("", raw.lower())
    if not hex_chars:
        return False
    if set(hex_chars) == {"f"}:
        return True
    return (int(hex_chars[:2], 16) & 1) == 1


def proto_label_from_series_id(series_id: str, candidates: Sequence[str]) -> str:
    """Resolve a numeric proto hash to a readable stack, else return *series_id*."""
    if not _is_digits(series_id):
        return series_id
    for candidate in candidates:
        if not candidate or _is_digits(candidate):
            continue
        if proto_series_hash(candidate) == series_id:
            return candidate
    for candidate in WELL_KNOWN_PROTOCOL_STACKS:
        if proto_series_hash(candidate) == series_id:
            return candidate
    return series_id


def proto_comparison_key(series_id: str, candidates: Sequence[str]) -> str:
    """Return the comparable readable key for either proto id representation."""
    return proto_label_from_series_id(series_id, candidates)
