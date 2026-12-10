"""Exact selected-ID selector detail (D9 checkpoint).

``SelectorDetailService.detail`` resolves ONE requested ``(source, series_id)`` to
the existing compact ``SelectorItem`` (or ``None`` when the key is unknown). It is
independent of any page / ``q`` / state / group filter and never calls the public
``page()``. The requested ``series_id`` / ``timeseries_id`` stay authoritative: a
wildcard, hash/plaintext or case sibling is never substituted for the request and
sibling/profile-base agreement is never treated as proof that the key exists.

Known sources (checked cheapest first, nothing cached across calls):

* live: ``conn`` raw ID list (representative or raw concrete); MAC/proto a single
  ``query_selector_distinct_page(allowed_ids=[id], limit=1)`` read.
* silent known: canonical exact bounds/frequency EXISTS
  (``query_selector_exact_identity``); eligible loaded-first-50 alarm members;
  MAC also the intended-segment selector inventory (first interface match).

Work scope disclosure: ``conn`` is always ``global_grouping_scan`` (the raw ID list
and, for wildcard requests, the unchanged whole-list grouping are held for one
call). Protocol requests that need the compact live-label vocabulary for a numeric
silent fallback report ``global_metadata_scan``; everything else is
``database_page``. Retained per call: the loaded alarm scope (<= 50 groups) and,
for conn, the raw ID list and its grouping.
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from typing import Any

from loguru import logger

from otalon_api.api.schemas.timeseries import (
    SelectorDetailRequest,
    SelectorDetailResponse,
    SelectorWorkScope,
)
from otalon_api.domain.time import time_policy
from otalon_api.domain.topology.uci import base_key_without_ports
from otalon_api.services.anomaly_service import _expand_series_ids_with_wildcards
from otalon_api.services.selector_identity import conn_item, mac_item, proto_comparison_key, proto_item
from otalon_api.services.selector_matching import (
    build_proto_alarm_sets,
    extract_alarm_macs,
    matches_port_collapse_sibling,
)
from otalon_api.services.selector_metadata import SelectorMetadata
from otalon_api.services.timeseries_service import TimeseriesService

_BATCH = 250
_DIGITS = re.compile(r"[0-9]+")
_NON_HEX = re.compile(r"[^a-f0-9]")
_MEASUREMENTS: dict[str, tuple[str, str]] = {
    "mac_traffic": ("mac_traffic", "mac_address"),
    "proto_traffic": ("proto_traffic", "protocol"),
}


def _is_digits(value: str) -> bool:
    return _DIGITS.fullmatch(value) is not None


def _is_excluded_mac(raw: str) -> bool:
    """Same rule as the MAC page: broadcast, or odd first octet of the lenient hex."""
    clean = _NON_HEX.sub("", raw.lower())
    if clean == "ffffffffffff":
        return True
    if not clean:
        return False
    return (int(clean[:2], 16) & 1) == 1


def _close(iterator: Any) -> None:
    close = getattr(iterator, "close", None)
    if callable(close):
        close()


class SelectorDetailService:
    """Exact selected-ID detail for ``conn``, ``mac_traffic`` and ``proto_traffic``."""

    def __init__(
        self,
        influx_repo: Any,
        postgres_repo: Any,
        settings: Any,
        aggregation_service: Any,
        proto_resolver: Any,
    ) -> None:
        self._influx = influx_repo
        self._postgres = postgres_repo
        self._settings = settings
        self._aggregation = aggregation_service
        self._proto_resolver = proto_resolver
        self._metadata = SelectorMetadata(postgres_repo)

    # ------------------------------------------------------------------ public

    def detail(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        """Return the exact item for the requested key, or ``None`` when unknown."""
        began = time.perf_counter()
        if request.source == "conn":
            result = self._conn(request)
        else:
            result = self._source(request)
        logger.info(
            "selector detail source={} found={} work_scope={} duration_ms={:.1f}",
            request.source,
            result is not None,
            result.work_scope if result is not None else "n/a",
            (time.perf_counter() - began) * 1000.0,
        )
        return result

    # -------------------------------------------------------------- alarm scope

    def _alarm_scope(self, request: SelectorDetailRequest) -> list[dict[str, Any]]:
        """Loaded-first-50 window only (never all historical groups)."""
        return [dict(g) for g in self._postgres.query_selector_alarm_scope(request.start, request.stop, None)]

    @staticmethod
    def _expanded_members(groups: Sequence[dict[str, Any]]) -> list[str]:
        members: list[str] = []
        for group in groups:
            series_ids = group.get("series_ids")
            originals = [str(s) for s in series_ids] if isinstance(series_ids, list) else []
            members.extend(_expand_series_ids_with_wildcards(originals))
        return members

    def _flags(self, module: str, ids: Sequence[str]) -> dict[str, dict[str, bool]]:
        return self._postgres.query_selector_profile_flags(module, list(ids))

    # -------------------------------------------------------------------- conn

    def _conn(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        rid = request.series_id
        parts = rid.split("/")
        wildcard = (parts[6] if len(parts) > 6 else "") == "*" or (parts[7] if len(parts) > 7 else "") == "*"

        service = TimeseriesService(self._influx, self._settings, self._postgres)
        members: list[str] | None = None
        rule_trained = False
        live = False
        if wildcard:
            raw_ids = [
                str(i)
                for i in service.list_ids(request.start, request.stop, nonzero=False, fields=[], group_wildcards=False)
            ]
            groups = self._aggregation.build_wildcard_groups(raw_ids)
            if rid in groups:
                group_members, rule_trained = groups[rid]
                members = [str(m) for m in group_members]
                live = True
            if not live and rid in set(raw_ids):
                members = [rid]
                live = True
                rule_trained = False
        elif service.has_exact_id(request.start, request.stop, rid):
            members = [rid]
            live = True
            rule_trained = False

        groups_scope = self._alarm_scope(request)
        scope_members = self._expanded_members(groups_scope)

        if not live:
            identity = self._postgres.query_selector_exact_identity("conn", rid)
            if not (identity["has_bounds"] or identity["has_frequency_profile"] or rid in set(scope_members)):
                return None
            members = [rid]

        member_list = members if members is not None else [rid]
        profiled_bases: set[tuple[str, ...]] = set()
        frequency_bases: set[tuple[str, ...]] = set()
        for offset in range(0, len(member_list), _BATCH):
            flags = self._flags("conn", member_list[offset : offset + _BATCH])
            for series_id, flag in flags.items():
                base = base_key_without_ports(series_id)
                if flag.get("profiled"):
                    profiled_bases.add(base)
                if flag.get("has_frequency_profile"):
                    frequency_bases.add(base)
        bases = [base_key_without_ports(m) for m in member_list]

        item = conn_item(
            rid,
            presence="live" if live else "silent",
            profiled=any(b in profiled_bases for b in bases),
            has_frequency_profile=any(b in frequency_bases for b in bases),
            member_count=len(member_list) if live else 1,
            rule_trained=rule_trained if live else False,
        )
        if any(matches_port_collapse_sibling(member, rid) for member in scope_members):
            item.state = "anomaly"

        if item.source_ip or item.source_mac or item.destination_ip or item.destination_mac:
            ips = [v for v in (item.source_ip, item.destination_ip) if v]
            macs = [v for v in (item.source_mac, item.destination_mac) if v]
            lookup = self._metadata.resolve(ips=ips, macs=macs)
            item.source_label = lookup.endpoint_label(item.source_ip, item.source_mac)
            item.destination_label = lookup.endpoint_label(item.destination_ip, item.destination_mac)

        if live and item.is_wildcard:
            start, stop = time_policy.ui_to_influx_query_range(request.start, request.stop)
            counts = self._influx.query_collapsed_port_counts(
                measurement=self._settings.netcap_measurement,
                id_tag=self._settings.netcap_id_tag,
                ids=[rid],
                start=start,
                stop=stop,
            )
            item.collapsed_port_count = counts.get(rid)
        return SelectorDetailResponse(item=item, work_scope="global_grouping_scan")

    # ------------------------------------------------------------- mac / proto

    def _live_exact(self, request: SelectorDetailRequest, *, mac: bool) -> bool:
        measurement, id_tag = _MEASUREMENTS[request.source]
        kwargs: dict[str, Any] = {"exclude_multicast_mac": True} if mac else {}
        page = self._influx.query_selector_distinct_page(
            measurement=measurement,
            id_tag=id_tag,
            start=request.start.isoformat(),
            stop=request.stop.isoformat(),
            nonzero=False,
            fields=[],
            limit=1,
            offset=0,
            direction="asc",
            allowed_ids=[request.series_id],
            **kwargs,
        )
        return request.series_id in [str(i) for i in page.items]

    def _source(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        if request.source == "mac_traffic":
            return self._mac(request)
        return self._proto(request)

    def _mac(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        rid = request.series_id
        if _is_excluded_mac(rid):
            return None
        key = rid.lower()
        groups = self._alarm_scope(request)
        union: set[str] = set()
        for group in groups:
            union |= {m.lower() for m in extract_alarm_macs(group)}

        live = self._live_exact(request, mac=True)
        if not live:
            identity = self._postgres.query_selector_exact_identity("mac_traffic", rid)
            known = (
                identity["has_bounds"]
                or identity["has_frequency_profile"]
                or key in union
                or self._inventory_has_mac(key)
            )
            if not known:
                return None

        name: str | None = None
        ip: str | None = None
        if live:
            name, ip = self._metadata.resolve(macs=[rid]).mac_enrichment(rid)
        flag = self._flags("mac_traffic", [rid]).get(rid, {})
        item = mac_item(
            rid,
            presence="live" if live else "silent",
            profiled=bool(flag.get("profiled")),
            has_frequency_profile=bool(flag.get("has_frequency_profile")),
            state="anomaly" if key in union else "normal",
            name=name,
            ip=ip,
        )
        return SelectorDetailResponse(item=item, work_scope="database_page")

    def _inventory_has_mac(self, key: str) -> bool:
        """True when an eligible (intended-segment) interface has exactly this MAC, case-insensitive."""
        iterator = self._postgres.iter_selector_metadata_batches(ips=None, macs=[key])
        try:
            for devices, interfaces in iterator:
                for device in devices:
                    device_id = device.get("id")
                    if device_id is None:
                        continue
                    for iface in interfaces.get(int(device_id), []):
                        raw_mac = iface.get("mac_address")
                        if raw_mac and str(raw_mac).lower() == key:
                            return True
        finally:
            _close(iterator)
        return False

    def _proto(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        rid = request.series_id
        groups = self._alarm_scope(request)
        augmented = [self._with_resolved_protocols(g) for g in groups]
        anomalous, _ = build_proto_alarm_sets(augmented)

        live = self._live_exact(request, mac=False)
        scope: SelectorWorkScope = "database_page"
        if live:
            label = str(self._proto_resolver.resolve_many([rid])[0])
        else:
            identity = self._postgres.query_selector_exact_identity("proto_traffic", rid)
            if not (identity["has_bounds"] or identity["has_frequency_profile"] or rid in anomalous):
                # Only the requested numeric identity is resolved (one bounded read). The
                # resolved label is proof only when it is itself an eligible loaded alarm
                # identity; a resolver echo or label without such a member never proves it.
                resolved = str(self._proto_resolver.resolve_many([rid])[0]) if _is_digits(rid) else rid
                if resolved == rid or _is_digits(resolved) or resolved not in anomalous:
                    return None
            known: list[str] = []
            if _is_digits(rid):
                known = self._live_vocabulary(request)
                scope = "global_metadata_scan"
            label = proto_comparison_key(rid, known)

        flag = self._flags("proto_traffic", [rid]).get(rid, {})
        item = proto_item(
            rid,
            label,
            presence="live" if live else "silent",
            profiled=bool(flag.get("profiled")),
            has_frequency_profile=bool(flag.get("has_frequency_profile")),
            state="anomaly" if (rid in anomalous or label in anomalous) else "normal",
        )
        return SelectorDetailResponse(item=item, work_scope=scope)

    def _with_resolved_protocols(self, group: dict[str, Any]) -> dict[str, Any]:
        """Add resolved labels of NUMERIC members to ``protocols`` (originals kept)."""
        series_ids = group.get("series_ids")
        numeric = (
            [s for s in series_ids if isinstance(s, str) and _is_digits(s)] if isinstance(series_ids, list) else []
        )
        protocols = list(group["protocols"]) if isinstance(group.get("protocols"), list) else []
        for offset in range(0, len(numeric), _BATCH):
            chunk = numeric[offset : offset + _BATCH]
            for sid, label in zip(chunk, self._proto_resolver.resolve_many(chunk)):
                label = str(label)
                if label != sid and not _is_digits(label) and label not in protocols:
                    protocols.append(label)
        result = dict(group)
        result["protocols"] = protocols
        return result

    def _live_vocabulary(self, request: SelectorDetailRequest) -> list[str]:
        """Compact distinct non-numeric live labels (<=250 IDs per SQL page; no row list kept)."""
        known: dict[str, None] = {}
        offset = 0
        while True:
            page = self._influx.query_selector_distinct_page(
                measurement="proto_traffic",
                id_tag="protocol",
                start=request.start.isoformat(),
                stop=request.stop.isoformat(),
                nonzero=False,
                fields=[],
                limit=_BATCH,
                offset=offset,
                direction="asc",
                allowed_ids=None,
            )
            ids = [str(i) for i in page.items]
            if not ids:
                break
            for label in self._proto_resolver.resolve_many(ids):
                label = str(label)
                if not _is_digits(label):
                    known[label] = None
            offset += _BATCH
            if offset >= page.total:
                break
        return list(known)
