"""Read-only historical packet-presence evidence for loaded inventory MACs."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Sequence


def normalize_mac(value: object) -> str | None:
    """Normalize supported MAC spellings; reject ambiguous identity strings."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{12}", candidate):
        compact = candidate.lower()
        return ":".join(compact[index : index + 2] for index in range(0, 12, 2))
    if re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", candidate):
        return candidate.lower()
    if re.fullmatch(r"[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}", candidate):
        return candidate.replace("-", ":").lower()
    if re.fullmatch(r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}", candidate):
        compact = candidate.replace(".", "").lower()
        return ":".join(compact[index : index + 2] for index in range(0, 12, 2))
    return None


def _validate_window(start: str, stop: str) -> None:
    try:
        start_value = datetime.fromisoformat(start.replace("Z", "+00:00"))
        stop_value = datetime.fromisoformat(stop.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError("start and stop must be valid ISO timestamps") from exc
    if "T" not in start or "T" not in stop:
        raise ValueError("start and stop must be ISO datetime timestamps")
    if start_value.tzinfo is None or start_value.utcoffset() is None:
        raise ValueError("start must include a timezone")
    if stop_value.tzinfo is None or stop_value.utcoffset() is None:
        raise ValueError("stop must include a timezone")
    if start_value >= stop_value:
        raise ValueError("start must be before stop")


def inventory_mac_presence(repo: Any, macs: Sequence[object], start: str, stop: str) -> dict[str, Any]:
    """Resolve requested MACs to present, absent, or unknown evidence.

    Only valid, unique identities are sent to the bounded repository query.
    Invalid or missing identities remain unknown, while a valid queried MAC
    can be absent only after the repository successfully returns its result.
    """
    if not isinstance(macs, Sequence) or isinstance(macs, (str, bytes)):
        raise ValueError("macs must be a sequence")
    if len(macs) > 250:
        raise ValueError("at most 250 MAC addresses may be requested")
    if not isinstance(start, str) or not isinstance(stop, str):
        raise ValueError("start and stop must be timestamp strings")
    _validate_window(start, stop)

    requested: list[object] = []
    valid: dict[str, str] = {}
    for raw in macs:
        requested.append(raw)
        normalized = normalize_mac(raw)
        if normalized is not None:
            valid.setdefault(normalized, normalized)

    found = repo.query_inventory_mac_presence(list(valid), start, stop) if valid else set()
    if not isinstance(found, set) or any(normalize_mac(mac) not in valid for mac in found):
        raise ValueError("repository returned an invalid inventory presence result")
    normalized_found = {normalized for mac in found if (normalized := normalize_mac(mac)) is not None}

    statuses = [
        (
            "unknown"
            if (normalized := normalize_mac(raw)) is None
            else ("present" if normalized in normalized_found else "absent")
        )
        for raw in requested
    ]
    return {
        "start": start,
        "stop": stop,
        "present_macs": sorted(normalized_found),
        "checked_macs": sorted(valid),
        "statuses": statuses,
    }
