"""Connection selector population (specialized D7 checkpoint).

``ConnectionSelectorPopulation.page`` serves ONE page of the ``conn`` selector
population while applying every global filter, the state filter, the sort and
the count BEFORE slicing, so totals never depend on the page.

Approved retained boundary (``work_scope = global_grouping_scan``): the whole raw
connection ID list and the grouped compact rows are held in memory for the
duration of one call; nothing is cached across calls. Worst case for the
private match index: many IDs sharing one exact/direct/reverse bucket degrade to
a scan of that bucket (the unchanged predicate is always the final arbiter).

The public ``SelectorService`` adapter dispatches ``conn`` to this population and
MAC / protocol to ``SourceSelectorPopulation``. Detail, alarm evidence and
routes are NOT part of this module yet.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

from loguru import logger

from otalon_api.api.schemas.timeseries import (
    SelectorAlarmPageRequest,
    SelectorAlarmPageResponse,
    SelectorDetailRequest,
    SelectorDetailResponse,
    SelectorItem,
    SelectorPageRequest,
    SelectorPageResponse,
)
from otalon_api.domain.time import time_policy
from otalon_api.domain.topology.uci import base_key_without_ports
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.aggregation_service import NetcapAggregationService
from otalon_api.services.anomaly_service import _expand_series_ids_with_wildcards
from otalon_api.services.selector_alarm_service import SelectorAlarmService
from otalon_api.services.selector_detail_service import SelectorDetailService
from otalon_api.services.selector_identity import conn_item
from otalon_api.services.selector_matching import matches_port_collapse_sibling
from otalon_api.services.selector_metadata import SelectorMetadata
from otalon_api.services.selector_source_population import SourceSelectorPopulation
from otalon_api.services.timeseries_service import TimeseriesService
from otalon_api.settings import Settings

_PROFILE_BATCH = 250
_LABEL_PAIR_BATCH = 125  # <=125 endpoint pairs -> <=125 IPs and <=125 MACs per metadata call


class UnsupportedSelectorSource(ValueError):
    """Raised when the specialized connection population receives a non-conn source."""


class SelectorAlarmGroupNotFound(LookupError):
    """Selected alarm group is not part of the loaded scope (router maps to 404 later)."""


def _seg(parts: list[str], index: int) -> str | None:
    return parts[index] if index < len(parts) else None


def _direct_key(parts: list[str]) -> tuple[str, ...]:
    padded = parts + [""] * max(0, 9 - len(parts))
    return tuple(padded[i] for i in (0, 1, 2, 3, 4, 5, 8))


class _UciMatchIndex:
    """Candidate narrowing for ``matches_port_collapse_sibling`` (verification stays exact).

    Buckets: exact string, literal direct base, and reverse (vlan, ip_proto,
    swapped IPs, protocols) split further by the MAC-OR condition. The predicate
    is symmetric, so one index serves both argument orders; callers pick the
    orientation when verifying. Ordinals preserve insertion order.
    """

    def __init__(self) -> None:
        self._values: list[str] = []
        self._exact: dict[str, list[int]] = {}
        self._direct: dict[tuple[str, ...], list[int]] = {}
        self._rev_dst_mac: dict[tuple[str | None, ...], list[int]] = {}
        self._rev_src_mac: dict[tuple[str | None, ...], list[int]] = {}

    def __len__(self) -> int:
        return len(self._values)

    @staticmethod
    def _rev_key(parts: list[str]) -> tuple[str | None, ...]:
        return tuple(_seg(parts, i) for i in (2, 3, 4, 5, 8))

    def add(self, value: str) -> int:
        ordinal = len(self._values)
        self._values.append(value)
        parts = value.split("/")
        self._exact.setdefault(value, []).append(ordinal)
        self._direct.setdefault(_direct_key(parts), []).append(ordinal)
        rev = self._rev_key(parts)
        self._rev_dst_mac.setdefault(rev + (_seg(parts, 1),), []).append(ordinal)
        self._rev_src_mac.setdefault(rev + (_seg(parts, 0),), []).append(ordinal)
        return ordinal

    def candidate_ordinals(self, query: str) -> list[int]:
        """Ordinals that MAY match ``query`` (superset of true matches), ascending."""
        parts = query.split("/")
        found: set[int] = set(self._exact.get(query, ()))
        found.update(self._direct.get(_direct_key(parts), ()))
        q_rev = (_seg(parts, 2), _seg(parts, 3), _seg(parts, 5), _seg(parts, 4), _seg(parts, 8))
        found.update(self._rev_dst_mac.get(q_rev + (_seg(parts, 0),), ()))
        found.update(self._rev_src_mac.get(q_rev + (_seg(parts, 1),), ()))
        return sorted(found)

    def first_match(self, query: str, *, query_is_left: bool) -> str | None:
        """First stored value (insertion order) matching ``query`` under the unchanged predicate."""
        for ordinal in self.candidate_ordinals(query):
            stored = self._values[ordinal]
            left, right = (query, stored) if query_is_left else (stored, query)
            if matches_port_collapse_sibling(left, right):
                return stored
        return None

    def any_match(self, query: str, *, query_is_left: bool) -> bool:
        return self.first_match(query, query_is_left=query_is_left) is not None


def _close(iterator: Any) -> None:
    close = getattr(iterator, "close", None)
    if callable(close):
        close()


class ConnectionSelectorPopulation:
    """Selector page population for ``source == "conn"``.

    Constructor parameters (names are contract):
        influx_repo: InfluxDB repository (raw IDs, collapsed counts for RETURNED wildcards only).
        postgres_repo: PostgreSQL repository (profile flags, frequency profile stream,
            alarm scope, metadata batches).
        settings: Application settings (measurement / id tag names).
        aggregation_service: Unchanged ``NetcapAggregationService`` used for whole-list grouping.
        proto_resolver: Protocol-hash resolver. Held for the next checkpoint; the connection
            matcher uses the ordered raw ``series_ids`` only and does not call it.
    """

    def __init__(
        self,
        influx_repo: InfluxRepository,
        postgres_repo: PostgresRepository,
        settings: Settings,
        aggregation_service: NetcapAggregationService,
        proto_resolver: Any,
    ) -> None:
        self._influx = influx_repo
        self._postgres = postgres_repo
        self._settings = settings
        self._aggregation = aggregation_service
        self._proto_resolver = proto_resolver
        self._metadata = SelectorMetadata(postgres_repo)
        self._stats: dict[str, int] = {}

    # ------------------------------------------------------------------ public

    def page(self, request: SelectorPageRequest) -> SelectorPageResponse:
        """Return one globally filtered/sorted page of the connection population."""
        if request.source != "conn":
            raise UnsupportedSelectorSource(
                f"ConnectionSelectorPopulation only supports source 'conn', got {request.source!r}"
            )
        began = time.perf_counter()
        self._stats = {"flag_queries": 0, "metadata_resolves": 0, "collapsed_queries": 0}
        start_str, stop_str = time_policy.ui_to_influx_query_range(request.start, request.stop)

        scope_groups = self._load_alarm_scope(request)
        selected_members = self._selected_members(request, scope_groups)

        raw_ids = self._raw_ids(request)
        groups = self._aggregation.build_wildcard_groups(raw_ids)
        profiled_bases, frequency_bases = self._profile_bases(raw_ids)

        rows: list[SelectorItem] = []
        for wildcard, (members, rule_trained) in sorted(groups.items()):
            bases = [base_key_without_ports(m) for m in members]
            rows.append(
                conn_item(
                    wildcard,
                    presence="live",
                    profiled=any(b in profiled_bases for b in bases),
                    has_frequency_profile=any(b in frequency_bases for b in bases),
                    member_count=len(members),
                    rule_trained=rule_trained,
                )
            )

        silent_ids, silent_total, profile_identity_count = self._silent_profiles(
            set(groups), keep=request.include_silent_profiled
        )
        for sid in silent_ids:
            rows.append(
                conn_item(
                    sid,
                    presence="silent",
                    profiled=True,
                    has_frequency_profile=True,
                    member_count=1,
                    rule_trained=False,
                )
            )

        if selected_members:
            rows = self._apply_selected_group(rows, selected_members, profiled_bases, frequency_bases)

        self._mark_state(rows, [m for _, members in scope_groups for m in members])

        needs_labels = (
            request.q is not None
            or request.source_q is not None
            or request.destination_q is not None
            or request.sort in {"source", "destination"}
        )
        if needs_labels:
            self._apply_labels(rows)
        rows = [item for item in rows if self._passes(item, request)]
        rows = self._sort(rows, request.sort, request.direction)

        total = len(rows)
        items = rows[request.offset : request.offset + request.limit]
        if not needs_labels:
            self._apply_labels(items)
        self._enrich_collapsed(items, start_str, stop_str)

        logger.info(
            "selector conn page raw_count={} grouped_count={} profile_identity_count={} "
            "flag_queries={} metadata_resolves={} collapsed_queries={} total={} duration_ms={:.1f}",
            len(raw_ids),
            len(groups),
            profile_identity_count,
            self._stats["flag_queries"],
            self._stats["metadata_resolves"],
            self._stats["collapsed_queries"],
            total,
            (time.perf_counter() - began) * 1000.0,
        )
        return SelectorPageResponse(
            items=items,
            total=total,
            limit=request.limit,
            offset=request.offset,
            has_more=request.offset + len(items) < total,
            source="conn",
            start=request.start,
            stop=request.stop,
            silent_profiled_total=silent_total,
            work_scope="global_grouping_scan",
        )

    # ------------------------------------------------------------- population

    def _raw_ids(self, request: SelectorPageRequest) -> list[str]:
        service = TimeseriesService(self._influx, self._settings, self._postgres)
        ids = service.list_ids(
            request.start,
            request.stop,
            nonzero=request.nonzero,
            fields=list(request.fields),
            group_wildcards=False,
        )
        return [str(i) for i in ids]

    def _profile_bases(self, ids: Sequence[str]) -> tuple[set[tuple[str, ...]], set[tuple[str, ...]]]:
        """Union flagged base keys across <=250-ID batches (global base correlation)."""
        profiled: set[tuple[str, ...]] = set()
        frequency: set[tuple[str, ...]] = set()
        for offset in range(0, len(ids), _PROFILE_BATCH):
            batch = list(ids[offset : offset + _PROFILE_BATCH])
            self._stats["flag_queries"] += 1
            flags = self._postgres.query_selector_profile_flags("conn", batch)
            for series_id, flag in flags.items():
                if flag.get("profiled") or flag.get("has_frequency_profile"):
                    base = base_key_without_ports(series_id)
                    if flag.get("profiled"):
                        profiled.add(base)
                    if flag.get("has_frequency_profile"):
                        frequency.add(base)
        return profiled, frequency

    def _silent_profiles(self, live_keys: set[str], *, keep: bool) -> tuple[list[str], int, int]:
        """Stream canonical frequency IDs; silent = absent from EXACT live representative keys."""
        silent: dict[str, None] = {}
        seen = 0
        iterator: Iterator[list[dict[str, Any]]] = self._postgres.iter_selector_frequency_profiles("conn")
        try:
            for batch in iterator:
                for entry in batch:
                    seen += 1
                    sid = str(entry["series_id"])
                    if sid not in live_keys:
                        silent[sid] = None
        finally:
            _close(iterator)
        return (list(silent) if keep else []), len(silent), seen

    # ------------------------------------------------------------ alarm scope

    def _load_alarm_scope(self, request: SelectorPageRequest) -> list[tuple[str, list[str]]]:
        """Return ``[(group_id, ordered members)]``; originals first, expansions appended."""
        group_ids: list[str] | None = None
        if "alarm_group_ids" in request.model_fields_set:
            group_ids = [str(g) for g in request.alarm_group_ids]
        rows = self._postgres.query_selector_alarm_scope(request.start, request.stop, group_ids)
        scope: list[tuple[str, list[str]]] = []
        for row in rows:
            series_ids = row.get("series_ids")
            originals = [str(s) for s in series_ids] if isinstance(series_ids, list) else []
            scope.append((str(row["id"]), _expand_series_ids_with_wildcards(originals)))
        return scope

    @staticmethod
    def _selected_members(request: SelectorPageRequest, scope: list[tuple[str, list[str]]]) -> list[str] | None:
        if request.alarm_group_id is None:
            return None
        wanted = str(request.alarm_group_id)
        for group_id, members in scope:
            if group_id.replace("-", "") == wanted.replace("-", ""):
                return members
        raise SelectorAlarmGroupNotFound(f"alarm group {wanted} is not in the loaded selector scope")

    def _apply_selected_group(
        self,
        rows: list[SelectorItem],
        members: list[str],
        global_profiled: set[tuple[str, ...]],
        global_frequency: set[tuple[str, ...]],
    ) -> list[SelectorItem]:
        """Selected-group filter + absent appends (UI ``alarmFilteredConnections``)."""
        member_index = _UciMatchIndex()
        for member in members:
            member_index.add(member)
        base = [r for r in rows if member_index.any_match(r.series_id, query_is_left=True)]
        accepted = _UciMatchIndex()
        for row in base:
            accepted.add(row.series_id)
        absent: list[str] = []
        for sid in members:
            if "/" not in sid:
                continue
            if accepted.any_match(sid, query_is_left=False):
                continue
            accepted.add(sid)
            absent.append(sid)
        if not absent:
            return base
        new_profiled, new_frequency = self._profile_bases(absent)
        profiled = new_profiled | global_profiled
        frequency = new_frequency | global_frequency
        for sid in absent:
            b = base_key_without_ports(sid)
            base.append(
                conn_item(
                    sid,
                    presence="silent",
                    profiled=b in profiled,
                    has_frequency_profile=b in frequency,
                    member_count=1,
                    rule_trained=False,
                )
            )
        return base

    @staticmethod
    def _mark_state(rows: list[SelectorItem], scope_members: list[str]) -> None:
        """State is member->candidate over the union of the loaded alarm scope."""
        if not scope_members:
            return
        index = _UciMatchIndex()
        for member in scope_members:
            index.add(member)
        for row in rows:
            if index.any_match(row.series_id, query_is_left=False):
                row.state = "anomaly"

    # -------------------------------------------------------------- metadata

    def _apply_labels(self, items: Sequence[SelectorItem]) -> None:
        """Resolve labels in <=125 endpoint-pair batches; devices are discarded per batch."""
        pairs: dict[tuple[str, str], None] = {}
        for item in items:
            for ip, mac in ((item.source_ip, item.source_mac), (item.destination_ip, item.destination_mac)):
                if ip or mac:
                    pairs[(ip or "", mac or "")] = None
        labels: dict[tuple[str, str], str] = {}
        ordered = list(pairs)
        for offset in range(0, len(ordered), _LABEL_PAIR_BATCH):
            chunk = ordered[offset : offset + _LABEL_PAIR_BATCH]
            self._stats["metadata_resolves"] += 1
            lookup = self._metadata.resolve(
                ips=[ip for ip, _ in chunk if ip],
                macs=[mac for _, mac in chunk if mac],
            )
            for ip, mac in chunk:
                labels[(ip, mac)] = lookup.endpoint_label(ip, mac)
        for item in items:
            item.source_label = labels.get((item.source_ip or "", item.source_mac or ""), item.source_label)
            item.destination_label = labels.get(
                (item.destination_ip or "", item.destination_mac or ""), item.destination_label
            )

    def _enrich_collapsed(self, items: Sequence[SelectorItem], start: str, stop: str) -> None:
        """Collapsed counts for the RETURNED live wildcard representatives only (<=250)."""
        wildcard_ids = list(dict.fromkeys(i.series_id for i in items if i.is_wildcard and i.presence == "live"))
        if not wildcard_ids:
            return
        self._stats["collapsed_queries"] += 1
        counts = self._influx.query_collapsed_port_counts(
            measurement=self._settings.netcap_measurement,
            id_tag=self._settings.netcap_id_tag,
            ids=wildcard_ids,
            start=start,
            stop=stop,
        )
        for item in items:
            if item.is_wildcard and item.presence == "live":
                item.collapsed_port_count = counts.get(item.series_id)

    # ------------------------------------------------------ filters and sort

    @staticmethod
    def _passes(item: SelectorItem, request: SelectorPageRequest) -> bool:
        if request.state is not None and item.state != request.state:
            return False
        if request.q is not None:
            needle = request.q.lower()
            fields = (
                item.series_id,
                item.series_display,
                item.display_label,
                item.source_ip,
                item.source_mac,
                item.destination_ip,
                item.destination_mac,
                item.source_label,
                item.destination_label,
                item.name,
                item.ip,
            )
            if not any(f is not None and needle in f.lower() for f in fields):
                return False
        if request.source_q is not None:
            needle = request.source_q.lower()
            if not any(
                f is not None and needle in f.lower() for f in (item.source_label, item.source_ip, item.source_mac)
            ):
                return False
        if request.destination_q is not None:
            needle = request.destination_q.lower()
            if not any(
                f is not None and needle in f.lower()
                for f in (item.destination_label, item.destination_ip, item.destination_mac)
            ):
                return False
        if request.protocol_q is not None:
            needle = request.protocol_q.lower()
            if not any(f is not None and needle in f.lower() for f in (item.protocol, item.port)):
                return False
        return True

    @staticmethod
    def _sort(rows: list[SelectorItem], sort: str, direction: str) -> list[SelectorItem]:
        """Primary direction only; nulls last both ways; ties live, module, series_id ascending."""
        keys: dict[str, Callable[[SelectorItem], str | None]] = {
            "identity": lambda r: r.series_id,
            "state": lambda r: "0" if r.state == "anomaly" else "1",
            "source": lambda r: r.source_label,
            "destination": lambda r: r.destination_label,
            "protocol": lambda r: r.protocol,
            "port": lambda r: r.port,
        }
        key = keys[sort]
        ordered = sorted(rows, key=lambda r: (0 if r.presence == "live" else 1, r.module, r.series_id))
        present = [r for r in ordered if key(r) is not None]
        missing = [r for r in ordered if key(r) is None]
        present.sort(key=lambda r: key(r) or "", reverse=direction == "desc")
        return present + missing


class SelectorService:
    """Public selector adapter dispatching by source."""

    def __init__(
        self,
        influx_repo: InfluxRepository,
        postgres_repo: PostgresRepository,
        settings: Settings,
        aggregation_service: NetcapAggregationService,
        proto_resolver: Any,
    ) -> None:
        self._conn = ConnectionSelectorPopulation(
            influx_repo, postgres_repo, settings, aggregation_service, proto_resolver
        )
        self._source = SourceSelectorPopulation(influx_repo, postgres_repo, settings, proto_resolver)
        self._detail = SelectorDetailService(influx_repo, postgres_repo, settings, aggregation_service, proto_resolver)
        self._alarm = SelectorAlarmService(influx_repo, postgres_repo, settings, aggregation_service, proto_resolver)

    def alarm_page(self, request: SelectorAlarmPageRequest) -> SelectorAlarmPageResponse | None:
        """Serve the selected-key alarm evidence page, or None when the ID is unknown."""
        return self._alarm.alarm_page(request)

    def detail(self, request: SelectorDetailRequest) -> SelectorDetailResponse | None:
        """Serve one exact selected-ID detail, or None when the ID is unknown."""
        return self._detail.detail(request)

    def page(self, request: SelectorPageRequest) -> SelectorPageResponse:
        """Serve one selector page from the population matching ``request.source``."""
        if request.source == "conn":
            return self._conn.page(request)
        return self._source.page(request)
