"""UCI parsing with split limit for safe IPv6 and protocol stack handling."""

import ipaddress
from collections.abc import Iterable
from functools import lru_cache
from typing import NamedTuple

from otalon_common.uci.constants import UCI_FIELDS, UCI_SEGMENT_COUNT


class UciParts(NamedTuple):
    """Parsed UCI components as a named tuple with exactly 9 fields."""

    src_mac: str
    dst_mac: str
    vlan: str
    ip_proto: str
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    protocols: str


def parse_uci(uci: str) -> UciParts:
    """Parse a UCI string into its component fields.

    Uses ``split("/", 8)`` to produce at most 9 segments, correctly handling
    IPv6 addresses and protocol stacks containing slashes (e.g., ``TCP/HTTP``).

    Args:
        uci: The UCI string to parse.

    Returns:
        A UciParts named tuple with all 9 fields populated (missing segments
        are padded with empty strings).
    """
    parts = uci.split("/", 8)
    padded = parts + [""] * (UCI_SEGMENT_COUNT - len(parts))
    return UciParts(*padded[:UCI_SEGMENT_COUNT])


def parse_uci_to_dict(uci: str) -> dict[str, str]:
    """Parse a UCI string into a dictionary mapping field names to values.

    Args:
        uci: The UCI string to parse.

    Returns:
        A dict with all 9 UCI field names as keys.
    """
    parts = parse_uci(uci)
    return dict(zip(UCI_FIELDS, parts))


def normalize_uci(uci: str) -> str:
    """Normalize a UCI string by canonicalizing IPv6 addresses.

    Args:
        uci: The UCI string to normalize.

    Returns:
        The UCI string with IPv6 addresses in compressed canonical form.
    """
    parts = parse_uci(uci)
    src_ip = _normalize_ip(parts.src_ip)
    dst_ip = _normalize_ip(parts.dst_ip)
    normalized = parts._replace(src_ip=src_ip, dst_ip=dst_ip)
    return "/".join(normalized)


_BATCH_IP_CACHE_SIZE = 4096


def normalize_uci_batch(ucis: Iterable[str]) -> list[str]:
    """Normalize many UCI strings exactly like ``normalize_uci``, reusing IP results.

    Output order, duplicates, padding of short UCIs, protocol slashes and malformed
    addresses are identical to ``[normalize_uci(u) for u in ucis]``. The only
    difference is that ``_normalize_ip`` results are memoized in a bounded
    (``maxsize=4096``) LRU cache that is created for this call and discarded on
    return, so nothing is ever shared across calls or requests.

    Args:
        ucis: UCI strings to normalize.

    Returns:
        A list of normalized UCI strings in input order.
    """
    cached_ip = lru_cache(maxsize=_BATCH_IP_CACHE_SIZE)(_normalize_ip)
    result: list[str] = []
    append = result.append
    for uci in ucis:
        parts = uci.split("/", 8)
        missing = UCI_SEGMENT_COUNT - len(parts)
        if missing > 0:
            parts.extend([""] * missing)
        parts[4] = cached_ip(parts[4])
        parts[5] = cached_ip(parts[5])
        append("/".join(parts))
    return result


def _normalize_ip(ip_str: str) -> str:
    """Normalize an IP address string to its canonical form.

    Args:
        ip_str: The IP address string (IPv4 or IPv6).

    Returns:
        The canonical string representation, or the original string if parsing fails.
    """
    if not ip_str:
        return ip_str
    try:
        return str(ipaddress.ip_address(ip_str))
    except ValueError:
        return ip_str
