"""Bounded device metadata lookup for selector rows.

Endpoint lookups follow ``useDeviceLookup.ts`` (trimmed IP, trimmed lowercase
MAC, first winner wins even without a hostname). MAC enrichment follows
``macSourcesStore.enrichWithDevices`` (lowercase without trim, independent
first winner). Only requested keys are retained; nothing is cached.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

MAX_METADATA_KEYS = 250


class MetadataRepository(Protocol):
    """Repository seam providing the streamed selector metadata batches."""

    def iter_selector_metadata_batches(
        self,
        ips: Sequence[str] | None = None,
        macs: Sequence[str] | None = None,
    ) -> Iterator[tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]]]]:
        """Yield device batches with their interfaces in source order."""
        ...


@dataclass(frozen=True)
class _DeviceInfo:
    """Name fields of the device that owns a winning interface."""

    hostname: str | None
    product_name: str | None
    device_family: str | None

    def best_name(self) -> str | None:
        """Return hostname, then product name, then device family."""
        return self.hostname or self.product_name or self.device_family or None


def _info_from(device: dict[str, Any]) -> _DeviceInfo:
    return _DeviceInfo(
        hostname=device.get("hostname"),
        product_name=device.get("product_name"),
        device_family=device.get("device_family"),
    )


class MetadataLookup:
    """Compact lookup maps holding only requested keys."""

    def __init__(
        self,
        by_ip: dict[str, _DeviceInfo] | None = None,
        by_mac: dict[str, _DeviceInfo] | None = None,
        mac_winners: dict[str, tuple[str | None, str | None]] | None = None,
    ) -> None:
        self._by_ip: dict[str, _DeviceInfo] = by_ip or {}
        self._by_mac: dict[str, _DeviceInfo] = by_mac or {}
        self._mac_winners: dict[str, tuple[str | None, str | None]] = mac_winners or {}

    def endpoint_label(self, ip: str | None, mac: str | None) -> str:
        """Return hostname(by IP), hostname(by MAC), raw IP, raw MAC, else empty."""
        ip_str = (ip or "").strip()
        mac_str = (mac or "").strip()
        if ip_str:
            info = self._by_ip.get(ip_str)
            if info is not None and info.hostname:
                return info.hostname
        if mac_str:
            info = self._by_mac.get(mac_str.lower())
            if info is not None and info.hostname:
                return info.hostname
        return ip_str or mac_str or ""

    def name_for_endpoint(self, ip: str | None, mac: str | None) -> str | None:
        """Return the best asset name by IP, then by MAC, else None."""
        ip_str = (ip or "").strip()
        mac_str = (mac or "").strip().lower()
        if ip_str:
            info = self._by_ip.get(ip_str)
            if info is not None:
                name = info.best_name()
                if name:
                    return name
        if mac_str:
            info = self._by_mac.get(mac_str)
            if info is not None:
                name = info.best_name()
                if name:
                    return name
        return None

    def mac_enrichment(self, mac: str) -> tuple[str | None, str | None]:
        """Return (name, ip) of the first winning interface for an untrimmed lowercase MAC."""
        return self._mac_winners.get(mac.lower(), (None, None))


def _distinct_endpoint_ips(ips: Sequence[str]) -> set[str]:
    return {value.strip() for value in ips if value and value.strip()}


class SelectorMetadata:
    """Resolve bounded selector metadata through the repository iterator."""

    def __init__(self, postgres_repo: MetadataRepository) -> None:
        self._repo = postgres_repo

    def matching_mac_keys(self, needle: str) -> list[str] | None:
        """Return first-winning metadata MAC keys matching literal selector text.

        ``None`` is an explicit overflow marker. The global winner set is kept
        only for exact first-winner deduplication; matching candidates remain
        bounded to ``MAX_METADATA_KEYS``.
        """
        lowered = needle.lower()
        seen: set[str] = set()
        matches: list[str] = []
        iterator = self._repo.iter_selector_metadata_batches()
        try:
            for devices, interfaces in iterator:
                for device in devices:
                    device_id = device.get("id")
                    if device_id is None:
                        continue
                    name = _info_from(device).best_name()
                    for iface in interfaces.get(int(device_id), []):
                        raw_mac = iface.get("mac_address")
                        if not raw_mac:
                            continue
                        key = str(raw_mac).lower()
                        if key in seen:
                            continue
                        seen.add(key)
                        raw_ip = iface.get("ipv4_address")
                        if (name is not None and lowered in str(name).lower()) or (
                            raw_ip is not None and lowered in str(raw_ip).lower()
                        ):
                            if len(matches) == MAX_METADATA_KEYS:
                                return None
                            matches.append(key)
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()
        return matches

    def resolve(self, *, ips: Sequence[str] = (), macs: Sequence[str] = ()) -> MetadataLookup:
        """Stream metadata batches and keep winners only for the supplied keys."""
        ip_keys = _distinct_endpoint_ips(ips)
        mac_endpoint_keys = {value.strip().lower() for value in macs if value and value.strip()}
        mac_enrich_keys = {value.lower() for value in macs if value}
        if max(len(ip_keys), len(mac_endpoint_keys), len(mac_enrich_keys)) > MAX_METADATA_KEYS:
            raise ValueError(f"selector metadata accepts at most {MAX_METADATA_KEYS} keys per type")
        if not ip_keys and not mac_endpoint_keys and not mac_enrich_keys:
            return MetadataLookup()

        by_ip: dict[str, _DeviceInfo] = {}
        by_mac: dict[str, _DeviceInfo] = {}
        mac_winners: dict[str, tuple[str | None, str | None]] = {}

        iterator = self._repo.iter_selector_metadata_batches(
            ips=sorted(ip_keys),
            macs=sorted(mac_endpoint_keys | {key.strip() for key in mac_enrich_keys if key.strip()}),
        )
        try:
            for devices, interfaces in iterator:
                for device in devices:
                    device_id = device.get("id")
                    if device_id is None:
                        continue
                    info = _info_from(device)
                    name = info.best_name()
                    for iface in interfaces.get(int(device_id), []):
                        raw_mac = iface.get("mac_address")
                        raw_ip = iface.get("ipv4_address")
                        if raw_mac:
                            endpoint_mac = str(raw_mac).strip().lower()
                            if endpoint_mac in mac_endpoint_keys and endpoint_mac not in by_mac:
                                by_mac[endpoint_mac] = info
                            enrich_mac = str(raw_mac).lower()
                            if enrich_mac in mac_enrich_keys and enrich_mac not in mac_winners:
                                winner_ip = None if raw_ip is None else str(raw_ip)
                                mac_winners[enrich_mac] = (name, winner_ip)
                        if raw_ip:
                            endpoint_ip = str(raw_ip).strip()
                            if endpoint_ip in ip_keys and endpoint_ip not in by_ip:
                                by_ip[endpoint_ip] = info
                if len(by_ip) == len(ip_keys) and len(by_mac) == len(mac_endpoint_keys):
                    if len(mac_winners) == len(mac_enrich_keys):
                        break
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()
        return MetadataLookup(by_ip, by_mac, mac_winners)
