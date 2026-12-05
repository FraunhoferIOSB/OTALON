"""API-local selectors for the unchanged UI alarm matching semantics."""

from __future__ import annotations

import re
from typing import Any, Sequence

_VALID_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_JS_PARSE_INT_HEX = re.compile(r"^\s*([+-]?)([0-9a-fA-F]+)")


def _segment(parts: list[str], index: int) -> str | None:
    """Return None for an absent JS array element, not an empty segment."""
    return parts[index] if index < len(parts) else None


def _base_key(parts: list[str]) -> tuple[str, ...]:
    padded = parts + [""] * max(0, 9 - len(parts))
    return tuple(padded[index] for index in (0, 1, 2, 3, 4, 5, 8))


def _js_parse_int_hex_prefix(value: str) -> int | None:
    text = value.lstrip()
    sign = 1
    if text.startswith(("+", "-")):
        if text[0] == "-":
            sign = -1
        text = text[1:]
    if text.startswith(("0x", "0X")):
        text = text[2:]
    match = _JS_PARSE_INT_HEX.match(text)
    if match is None:
        return None
    return sign * int(match.group(2), 16)


def _is_unicast_mac(value: str | None) -> bool:
    if not value or value.lower() == "ff:ff:ff:ff:ff:ff":
        return False
    first_octet = _js_parse_int_hex_prefix(value.split(":")[0])
    return first_octet is not None and (first_octet & 0x01) == 0


def matches_port_collapse_sibling(left: str, right: str) -> bool:
    """Mirror ``matchesPortCollapseSibling(left, right)`` without equivalence closure."""
    if left == right:
        return True
    left_parts = left.split("/")
    right_parts = right.split("/")
    direct_match = _base_key(left_parts) == _base_key(right_parts)
    all_unicast = all(
        _is_unicast_mac(value)
        for value in (
            _segment(left_parts, 0),
            _segment(left_parts, 1),
            _segment(right_parts, 0),
            _segment(right_parts, 1),
        )
    )
    reverse_match = (
        all_unicast
        and _segment(left_parts, 2) == _segment(right_parts, 2)
        and _segment(left_parts, 3) == _segment(right_parts, 3)
        and _segment(left_parts, 4) == _segment(right_parts, 5)
        and _segment(left_parts, 5) == _segment(right_parts, 4)
        and _segment(left_parts, 8) == _segment(right_parts, 8)
        and (_segment(left_parts, 0) == _segment(right_parts, 1) or _segment(left_parts, 1) == _segment(right_parts, 0))
        and (
            _segment(left_parts, 6) == "*"
            or _segment(right_parts, 7) == "*"
            or _segment(left_parts, 6) == _segment(right_parts, 7)
        )
        and (
            _segment(left_parts, 7) == "*"
            or _segment(right_parts, 6) == "*"
            or _segment(left_parts, 7) == _segment(right_parts, 6)
        )
    )
    return direct_match or reverse_match


def first_matching_member(series_ids: Sequence[str], candidates: Sequence[str]) -> str | None:
    """Return the first original member matching any candidate, evidence or not."""
    for series_id in series_ids:
        if any(matches_port_collapse_sibling(series_id, candidate) for candidate in candidates):
            return series_id
    return None


def extract_alarm_macs(group: dict[str, Any]) -> list[str]:
    """Collect valid bare/enrichment MACs with the UI's trim and case rules."""
    seen: set[str] = set()
    result: list[str] = []

    def add(value: Any) -> None:
        if not isinstance(value, str):
            return
        mac = value.strip()
        if not mac or _VALID_MAC.fullmatch(mac) is None:
            return
        key = mac.lower()
        if key not in seen:
            seen.add(key)
            result.append(mac)

    series_ids = group.get("series_ids")
    if isinstance(series_ids, list):
        for series_id in series_ids:
            add(series_id)
    enrichment = group.get("enrichment")
    bucket = enrichment.get("mac") if isinstance(enrichment, dict) else None
    if isinstance(bucket, list):
        for entry in bucket:
            if isinstance(entry, dict):
                add(entry.get("series_id"))
    return result


def build_proto_alarm_sets(groups: Sequence[dict[str, Any]]) -> tuple[set[str], dict[str, set[str]]]:
    """Return the union and per-group ID/protocol sets used by the UI matcher."""
    anomalous_ids: set[str] = set()
    group_protocol_map: dict[str, set[str]] = {}
    for group in groups:
        ids: set[str] = set()
        series_ids = group.get("series_ids")
        if isinstance(series_ids, list):
            ids.update(value for value in series_ids if isinstance(value, str))
        protocols = group.get("protocols")
        if isinstance(protocols, list):
            ids.update(value for value in protocols if isinstance(value, str))
        anomalous_ids.update(ids)
        group_protocol_map[str(group["id"])] = ids
    return anomalous_ids, group_protocol_map
