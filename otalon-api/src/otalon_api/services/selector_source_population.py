"""MAC / protocol selector population (D8 checkpoint).

``SourceSelectorPopulation.page`` serves ONE page of the ``mac_traffic`` or
``proto_traffic`` selector population. Every filter, state, sort and count is
applied before page slicing; nothing is cached across calls.

Work scopes (disclosure, not measurement):

* ``database_page``: identity sort without state or silent rows, including
  selected MAC groups and literal MAC text search with at most 250 matching
  first-winning metadata keys. Metadata overflow falls back to the exact scan.
  Empty MAC text is the same population as omitted text. The LIVE page and total come from ONE SQL
  ``query_selector_distinct_page`` call (limit <= 250); raw IDs are never
  enumerated. ``silent_profiled_total`` still streams canonical profile IDs
  (<= 250 per batch) and, for MAC, probes the SAME eligible live relation with
  bounded ``allowed_ids`` queries (<= 250 IDs each).
 * ``global_metadata_scan``: every other request. The live relation is streamed
  in SQL pages of <= 250 IDs (multicast excluded in SQL for MAC). A first pass
  counts the filtered population; ranking passes keep a sorted buffer of at most
  250 compact rows beyond a strict full-sort-tuple anchor, repeating the scan to
  skip ``offset`` (no O(offset) memory, no all-row list, no cached ID array).
   Protocol requests whose profile stream is non-empty also traverse the whole
   normalized protocol relation once to build the compact ``knownStacks`` vocabulary.

Retained compact boundaries (explicit, NOT constant memory): loaded alarm scope
groups (first 50 or the explicit loaded set), their lowercase MAC / protocol key
sets, and for protocols the distinct resolved live label vocabulary plus the
selected live comparison keys. At most one <= 250 batch, one <= 250 buffer and
<= 250 output rows of enriched ``SelectorItem`` are held at a time.
"""

from __future__ import annotations

import re
import time
from collections.abc import Generator, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from typing import Any

from loguru import logger

from otalon_api.api.schemas.timeseries import (
    SelectorItem,
    SelectorPageRequest,
    SelectorPageResponse,
    SelectorWorkScope,
)
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.selector_identity import mac_item, proto_comparison_key, proto_item
from otalon_api.services.selector_matching import build_proto_alarm_sets, extract_alarm_macs
from otalon_api.services.selector_metadata import SelectorMetadata
from otalon_api.settings import Settings

_BATCH = 250
_SOURCES: dict[str, tuple[str, str]] = {
    "mac_traffic": ("mac_traffic", "mac_address"),
    "proto_traffic": ("proto_traffic", "protocol"),
}
_NON_HEX = re.compile(r"[^a-f0-9]")
_DIGITS = re.compile(r"[0-9]+")


def is_excluded_mac(raw: str) -> bool:
    """UI MAC page rule: clean lowercase hex; broadcast, or odd first octet (lenient)."""
    clean = _NON_HEX.sub("", raw.lower())
    if clean == "ffffffffffff":
        return True
    if not clean:
        return False
    return (int(clean[:2], 16) & 1) == 1


def _is_digits(value: str) -> bool:
    return _DIGITS.fullmatch(value) is not None


class _Desc:
    """Reverse-ordered string wrapper for descending primary keys."""

    __slots__ = ("value",)

    def __init__(self, value: str) -> None:
        self.value = value

    def __lt__(self, other: _Desc) -> bool:
        return self.value > other.value

    def __gt__(self, other: _Desc) -> bool:
        return self.value < other.value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Desc) and self.value == other.value

    def __hash__(self) -> int:
        return hash(self.value)


@dataclass
class _Vocab:
    """Compact protocol vocabulary of the whole live window."""

    known: list[str]
    live_keys: set[str]


@dataclass
class _Call:
    """Per-call state (never shared across calls)."""

    request: SelectorPageRequest
    module: str
    measurement: str
    id_tag: str
    start: str
    stop: str
    mac_union: set[str] = field(default_factory=set)
    mac_selected: set[str] | None = None
    metadata_match_mac_ids: list[str] | None = None
    proto_anomalous: set[str] = field(default_factory=set)
    proto_selected: set[str] | None = None
    scope: SelectorWorkScope = "database_page"
    vocab: _Vocab | None = None
    silent_total: int = 0
    influx_queries: int = 0
    max_influx_limit: int = 0


class SourceSelectorPopulation:
    """Selector page population for ``mac_traffic`` and ``proto_traffic``."""

    def __init__(
        self,
        influx_repo: InfluxRepository,
        postgres_repo: PostgresRepository,
        settings: Settings,
        proto_resolver: Any,
    ) -> None:
        self._influx = influx_repo
        self._postgres = postgres_repo
        self._settings = settings
        self._proto_resolver = proto_resolver
        self._metadata = SelectorMetadata(postgres_repo)

    # ------------------------------------------------------------------ public

    def page(self, request: SelectorPageRequest) -> SelectorPageResponse:
        """Return one globally filtered/sorted page of the MAC or protocol population."""
        if request.source not in _SOURCES:
            from otalon_api.services.selector_service import UnsupportedSelectorSource

            raise UnsupportedSelectorSource(
                f"SourceSelectorPopulation supports mac_traffic/proto_traffic, got {request.source!r}"
            )
        began = time.perf_counter()
        measurement, id_tag = _SOURCES[request.source]
        call = _Call(
            request=request,
            module=request.source,
            measurement=measurement,
            id_tag=id_tag,
            start=request.start.isoformat(),
            stop=request.stop.isoformat(),
        )
        self._load_alarm_scope(call)

        if self._is_fast_path(request):
            if call.module == "mac_traffic" and request.q:
                metadata_matches = self._metadata.matching_mac_keys(request.q)
                if metadata_matches is None:
                    call.scope = "global_metadata_scan"
                    items, total, silent_total = self._scan_page(call)
                else:
                    call.metadata_match_mac_ids = metadata_matches
                    items, total, silent_total = self._fast_page(call)
            else:
                items, total, silent_total = self._fast_page(call)
        else:
            call.scope = "global_metadata_scan"
            items, total, silent_total = self._scan_page(call)

        logger.info(
            "selector {} page total={} silent_profiled_total={} influx_queries={} max_influx_limit={} "
            "work_scope={} duration_ms={:.1f}",
            request.source,
            total,
            silent_total,
            call.influx_queries,
            call.max_influx_limit,
            call.scope,
            (time.perf_counter() - began) * 1000.0,
        )
        return SelectorPageResponse(
            items=items,
            total=total,
            limit=request.limit,
            offset=request.offset,
            has_more=request.offset + len(items) < total,
            source=request.source,
            start=request.start,
            stop=request.stop,
            silent_profiled_total=silent_total,
            work_scope=call.scope,
        )

    # ------------------------------------------------------------- alarm scope

    def _load_alarm_scope(self, call: _Call) -> None:
        request = call.request
        group_ids: list[str] | None = None
        if "alarm_group_ids" in request.model_fields_set:
            group_ids = [str(g) for g in request.alarm_group_ids]
        groups = [dict(g) for g in self._postgres.query_selector_alarm_scope(request.start, request.stop, group_ids)]
        wanted = str(request.alarm_group_id) if request.alarm_group_id is not None else None
        if wanted is not None and all(str(g["id"]).replace("-", "") != wanted.replace("-", "") for g in groups):
            from otalon_api.services.selector_service import SelectorAlarmGroupNotFound

            raise SelectorAlarmGroupNotFound(f"alarm group {wanted} is not in the loaded selector scope")

        if wanted is not None:
            wanted = next(str(g["id"]) for g in groups if str(g["id"]).replace("-", "") == wanted.replace("-", ""))

        if call.module == "mac_traffic":
            for group in groups:
                macs = {m.lower() for m in extract_alarm_macs(group)}
                call.mac_union |= macs
                if wanted is not None and str(group["id"]).replace("-", "") == wanted.replace("-", ""):
                    call.mac_selected = macs
            return

        augmented = [self._with_resolved_protocols(group) for group in groups]
        anomalous, group_map = build_proto_alarm_sets(augmented)
        call.proto_anomalous = anomalous
        if wanted is not None:
            call.proto_selected = group_map[wanted]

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

    # ----------------------------------------------------------- live relation

    @staticmethod
    def _is_fast_path(request: SelectorPageRequest) -> bool:
        # A selected MAC group is a SQL predicate (``selected_mac_ids``), so it keeps the
        # single database page. A selected protocol group still needs resolved labels.
        selected_ok = request.alarm_group_id is None or request.source == "mac_traffic"
        return (
            request.sort == "identity"
            and (request.q is None or request.source == "mac_traffic")
            and request.state is None
            and selected_ok
            and not request.include_silent_profiled
        )

    def _live_page(
        self,
        call: _Call,
        *,
        limit: int,
        offset: int,
        direction: str = "asc",
        allowed: list[str] | None = None,
    ) -> Any:
        request = call.request
        call.influx_queries += 1
        call.max_influx_limit = max(call.max_influx_limit, limit)
        kwargs: dict[str, Any] = {}
        if call.module == "mac_traffic":
            kwargs["exclude_multicast_mac"] = True
            if call.mac_selected is not None:
                # Case-insensitive selected-group predicate applied in SQL before count/page.
                # ``allowed`` (silent-profile probe) stays exact and case-sensitive.
                kwargs["selected_mac_ids"] = sorted(call.mac_selected)
            if allowed is None and call.metadata_match_mac_ids is not None:
                kwargs["q"] = request.q
                kwargs["metadata_match_mac_ids"] = call.metadata_match_mac_ids
        return self._influx.query_selector_distinct_page(
            measurement=call.measurement,
            id_tag=call.id_tag,
            start=call.start,
            stop=call.stop,
            nonzero=request.nonzero,
            fields=list(request.fields),
            limit=limit,
            offset=offset,
            direction=direction,
            allowed_ids=allowed,
            **kwargs,
        )

    def _live_batches(self, call: _Call) -> Iterator[list[str]]:
        """Stream the eligible live IDs ascending in SQL pages of <= 250."""
        offset = 0
        while True:
            page = self._live_page(call, limit=_BATCH, offset=offset)
            ids = [str(i) for i in page.items]
            if not ids:
                return
            yield ids
            offset += _BATCH
            if offset >= page.total:
                return

    def _resolve_labels(self, ids: list[str]) -> list[str]:
        return [str(label) for label in self._proto_resolver.resolve_many(list(ids))]

    def _proto_row_selected(self, call: _Call, sid: str, label: str) -> bool:
        selected = call.proto_selected
        return selected is None or sid in selected or label in selected

    def _build_live(self, call: _Call, ids: list[str], *, need_meta: bool) -> list[SelectorItem]:
        """Live rows for one <= 250 ID batch after the selected-group filter."""
        items: list[SelectorItem] = []
        if call.module == "mac_traffic":
            selected = call.mac_selected
            kept = [i for i in ids if selected is None or i.lower() in selected]
            lookup = self._metadata.resolve(macs=kept) if need_meta and kept else None
            for sid in kept:
                name, ip = lookup.mac_enrichment(sid) if lookup is not None else (None, None)
                items.append(
                    mac_item(
                        sid,
                        profiled=False,
                        has_frequency_profile=False,
                        state="anomaly" if sid.lower() in call.mac_union else "normal",
                        name=name,
                        ip=ip,
                    )
                )
            return items
        labels = self._resolve_labels(ids)
        for sid, label in zip(ids, labels):
            if not self._proto_row_selected(call, sid, label):
                continue
            anomalous = sid in call.proto_anomalous or label in call.proto_anomalous
            items.append(
                proto_item(
                    sid,
                    label,
                    profiled=False,
                    has_frequency_profile=False,
                    state="anomaly" if anomalous else "normal",
                )
            )
        return items

    def _vocab(self, call: _Call) -> _Vocab:
        """Whole live-window protocol vocabulary (compact; disclosed boundary)."""
        if call.vocab is not None:
            return call.vocab
        call.scope = "global_metadata_scan"
        known: dict[str, None] = {}
        keys: set[str] = set()
        deferred: list[str] = []
        call.influx_queries += 1
        call.max_influx_limit = max(call.max_influx_limit, _BATCH)
        with closing(
            self._influx.iter_selector_protocol_ids(
                start=call.start,
                stop=call.stop,
                nonzero=call.request.nonzero,
                fields=list(call.request.fields),
            )
        ) as batches:
            for ids in batches:
                if len(ids) > _BATCH:
                    raise ValueError("Protocol vocabulary stream exceeded the selector batch size")
                for sid, label in zip(ids, self._resolve_labels(ids)):
                    if not _is_digits(label):
                        known[label] = None
                    if not self._proto_row_selected(call, sid, label):
                        continue
                    if _is_digits(label):
                        deferred.append(sid)
                    else:
                        keys.add(label)
        known_list = list(known)
        for sid in deferred:
            keys.add(proto_comparison_key(sid, known_list))
        call.vocab = _Vocab(known=known_list, live_keys=keys)
        return call.vocab

    # ------------------------------------------------------- silent profiles

    def _silent_batches(self, call: _Call) -> Generator[list[str], None, None]:
        """Yield silent profile IDs (<= 250 per batch) after live-absence checks."""
        iterator: Iterator[list[dict[str, Any]]] = self._postgres.iter_selector_frequency_profiles(call.module)
        try:
            for batch in iterator:
                ids = [str(entry["series_id"]) for entry in batch]
                if call.module == "mac_traffic":
                    candidates = [i for i in ids if not is_excluded_mac(i)]
                    present: set[str] = set()
                    if candidates:
                        page = self._live_page(call, limit=_BATCH, offset=0, allowed=candidates)
                        present = {str(i) for i in page.items}
                    selected = call.mac_selected
                    silent = [
                        i for i in candidates if not (i in present and (selected is None or i.lower() in selected))
                    ]
                else:
                    vocab = self._vocab(call)
                    silent = [i for i in ids if proto_comparison_key(i, vocab.known) not in vocab.live_keys]
                if silent:
                    yield silent
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()

    def _silent_items(self, call: _Call, ids: list[str]) -> list[SelectorItem]:
        if call.module == "mac_traffic":
            return [
                mac_item(i, presence="silent", profiled=True, has_frequency_profile=True, state="normal") for i in ids
            ]
        known = self._vocab(call).known
        return [
            proto_item(
                i,
                proto_comparison_key(i, known),
                presence="silent",
                profiled=True,
                has_frequency_profile=True,
                state="normal",
            )
            for i in ids
        ]

    # -------------------------------------------------------------- fast path

    def _fast_page(self, call: _Call) -> tuple[list[SelectorItem], int, int]:
        request = call.request
        page = self._live_page(call, limit=request.limit, offset=request.offset, direction=request.direction)
        ids = [str(i) for i in page.items]
        items = self._build_live(call, ids, need_meta=True)
        self._apply_flags(call, items)
        silent_total = 0
        with closing(self._silent_batches(call)) as batches:
            for silent in batches:
                silent_total += len(silent)
        return items, int(page.total), silent_total

    # -------------------------------------------------------------- scan path

    def _scan_page(self, call: _Call) -> tuple[list[SelectorItem], int, int]:
        request = call.request
        need_meta = call.module == "mac_traffic" and (request.q is not None or request.sort in {"name", "ip"})

        total = 0
        with closing(self._row_batches(call, need_meta, count_silent=True)) as batches:
            for batch in batches:
                total += sum(1 for _, item in batch if self._passes(item, request))
        silent_total = call.silent_total
        if request.offset >= total:
            return [], total, silent_total

        out: list[SelectorItem] = []
        anchor: tuple[Any, ...] | None = None
        skipped = 0
        while len(out) < request.limit:
            buffer = self._rank_pass(call, need_meta, anchor)
            if not buffer:
                break
            anchor = buffer[-1][0]
            low = max(0, request.offset - skipped)
            if low < len(buffer):
                out.extend(item for _, item in buffer[low : low + request.limit - len(out)])
            skipped += len(buffer)
            if len(buffer) < _BATCH:
                break
        if not need_meta and call.module == "mac_traffic":
            self._enrich_mac_output(out)
        self._apply_flags(call, out)
        return out, total, silent_total

    def _row_batches(
        self, call: _Call, need_meta: bool, *, count_silent: bool
    ) -> Generator[list[tuple[int, SelectorItem]], None, None]:
        """Stream (ordinal, item) batches: live ascending, then silent profile rows."""
        ordinal = 0
        for ids in self._live_batches(call):
            items = self._build_live(call, ids, need_meta=need_meta)
            if items:
                batch = [(ordinal + n, item) for n, item in enumerate(items)]
                ordinal += len(items)
                yield batch
        if not (count_silent or call.request.include_silent_profiled):
            return
        with closing(self._silent_batches(call)) as batches:
            for silent in batches:
                if count_silent:
                    call.silent_total += len(silent)
                if call.request.include_silent_profiled:
                    items = self._silent_items(call, silent)
                    batch = [(ordinal + n, item) for n, item in enumerate(items)]
                    ordinal += len(items)
                    yield batch

    def _rank_pass(
        self, call: _Call, need_meta: bool, anchor: tuple[Any, ...] | None
    ) -> list[tuple[tuple[Any, ...], SelectorItem]]:
        """Next <= 250 rows strictly after ``anchor`` in full sort-tuple order."""
        request = call.request
        buffer: list[tuple[tuple[Any, ...], SelectorItem]] = []
        with closing(self._row_batches(call, need_meta, count_silent=False)) as batches:
            for batch in batches:
                for ordinal, item in batch:
                    if not self._passes(item, request):
                        continue
                    key = self._key(item, request, ordinal)
                    if anchor is not None and not key > anchor:
                        continue
                    # Bounded rank replacement: ``buffer`` stays ascending by the
                    # strict full key (unique via ordinal) and never exceeds _BATCH
                    # at any instant. When full, a candidate not strictly before the
                    # current worst is dropped; otherwise the worst is removed BEFORE
                    # the candidate is inserted (never append-then-trim).
                    if len(buffer) >= _BATCH:
                        if not key < buffer[-1][0]:
                            continue
                        buffer.pop()
                    low, high = 0, len(buffer)
                    while low < high:
                        mid = (low + high) // 2
                        if buffer[mid][0] < key:
                            low = mid + 1
                        else:
                            high = mid
                    buffer.insert(low, (key, item))
        return buffer

    # ----------------------------------------------------- filters, keys, flags

    @staticmethod
    def _passes(item: SelectorItem, request: SelectorPageRequest) -> bool:
        if request.state is not None and item.state != request.state:
            return False
        if request.q is not None:
            needle = request.q.lower()
            fields = (item.series_id, item.series_display, item.display_label, item.name, item.ip, item.protocol)
            if not any(f is not None and needle in f.lower() for f in fields):
                return False
        return True

    @staticmethod
    def _key(item: SelectorItem, request: SelectorPageRequest, ordinal: int) -> tuple[Any, ...]:
        """Strict tuple: primary (nulls last, direction), live first, module, id, ordinal."""
        main: str | None
        if request.sort == "identity":
            main = item.series_id
        elif request.sort == "state":
            main = "0" if item.state == "anomaly" else "1"
        elif request.sort == "name":
            main = item.name
        elif request.sort == "ip":
            main = item.ip
        else:
            main = item.protocol
        head: tuple[int, Any]
        if main is None:
            head = (1, "")
        else:
            head = (0, _Desc(main) if request.direction == "desc" else main)
        return (head[0], head[1], 0 if item.presence == "live" else 1, item.module, item.series_id, ordinal)

    def _enrich_mac_output(self, items: list[SelectorItem]) -> None:
        live = [i for i in items if i.presence == "live"]
        if not live:
            return
        lookup = self._metadata.resolve(macs=[i.series_id for i in live])
        for item in live:
            name, ip = lookup.mac_enrichment(item.series_id)
            item.name = name
            item.ip = ip
            item.display_label = name or item.series_id

    def _apply_flags(self, call: _Call, items: list[SelectorItem]) -> None:
        """Profile flags for RETURNED live rows only (<= 250 per query)."""
        live = [i for i in items if i.presence == "live"]
        for offset in range(0, len(live), _BATCH):
            chunk = live[offset : offset + _BATCH]
            flags = self._postgres.query_selector_profile_flags(call.module, [i.series_id for i in chunk])
            for item in chunk:
                flag = flags.get(item.series_id, {})
                item.profiled = bool(flag.get("profiled"))
                item.has_frequency_profile = bool(flag.get("has_frequency_profile"))
