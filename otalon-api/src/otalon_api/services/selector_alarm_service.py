"""Selected-key alarm evidence page (D10 checkpoint).

``SelectorAlarmService.alarm_page`` returns the alarm groups of the loaded scope that
match ONE requested exact selector key, with that key's evidence only:

* scope: the legacy first-50 window, or exactly the supplied group IDs (never a union);
* identity: proven by ``SelectorDetailService`` under the SAME already-read groups;
* matching: ``first_matching_member`` over the original + wildcard-expanded members,
  no later-member substitution and no equivalence closure;
* evidence: exact-candidate direct SQL per selected module, Bound Review fallback only
  when the combined direct feature set is empty (mirrors ``fetchAffectedFeatures``);
* badge/total: over ALL matching groups before the page slice.

Nothing is cached or mutated; query errors propagate. Retained per call: the scoped
groups (<= 250) and one compact evidence entry per matching group.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any, Literal

from otalon_api.api.schemas.timeseries import (
    SelectedAlarmBadge,
    SelectedAlarmSummary,
    SelectorAlarmPageRequest,
    SelectorAlarmPageResponse,
    SelectorDetailRequest,
)
from otalon_api.domain.netcap.models import ALL_FEATURES, MAC_FEATURES, PROTO_FEATURES
from otalon_api.domain.time import time_policy
from otalon_api.services.anomaly_service import _expand_series_ids_with_wildcards
from otalon_api.services.selector_detail_service import SelectorDetailService
from otalon_api.services.selector_matching import first_matching_member

_SUPPORTED_MODULES = ("conn", "mac_traffic", "proto_traffic")
_FEATURE_MAP: dict[str, list[str]] = {
    "conn": list(ALL_FEATURES),
    "mac_traffic": list(MAC_FEATURES),
    "proto_traffic": list(PROTO_FEATURES),
}
_POINT_WIDENING = timedelta(milliseconds=1)


def _instant(value: Any) -> datetime:
    """Aware UTC instant under the accepted naive-is-local time policy."""
    return datetime.fromisoformat(time_policy.ui_to_influx_query_range(value, value)[0])


def _primary_type(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _selected_modules(group: dict[str, Any], members: Sequence[str]) -> list[str]:
    """Modules ``fetchAffectedFeatures`` reads, restricted to supported ones, in source order."""
    modules: dict[str, None] = {}
    module = group.get("module")
    if module == "multi":
        enrichment = group.get("enrichment")
        for bucket in ("mac", "proto"):
            entries = enrichment.get(bucket) if isinstance(enrichment, dict) else None
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, dict) and "module" in entry:
                    modules[str(entry["module"])] = None
        if any("/" in member for member in members):
            modules["conn"] = None
    else:
        modules["conn" if module == "netcap" else str(module)] = None
    mapped: dict[str, None] = {}
    for name in modules:
        name = "conn" if name == "netcap" else name
        if name in _SUPPORTED_MODULES:
            mapped[name] = None
    return list(mapped)


class SelectorAlarmService:
    """Exact selected-key alarm evidence with true totals and a full-scope badge."""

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

    # ------------------------------------------------------------------ public

    def alarm_page(self, request: SelectorAlarmPageRequest) -> SelectorAlarmPageResponse | None:
        """Return the selected-key alarm page, or ``None`` when the key is unknown."""
        # Presence, not truthiness: an explicitly empty scope must stay [] and never
        # borrow the default first-50 window; an omitted scope is None.
        group_ids: list[str] | None = None
        if "alarm_group_ids" in request.model_fields_set:
            group_ids = [str(g) for g in request.alarm_group_ids]
        groups = [dict(g) for g in self._postgres.query_selector_alarm_scope(request.start, request.stop, group_ids)]

        detail = self._detail_service(groups).detail(
            SelectorDetailRequest(
                source=request.source,
                series_id=request.series_id,
                start=request.start,
                stop=request.stop,
            )
        )
        if detail is None:
            return None

        candidates = [request.series_id]
        if request.source == "proto_traffic":
            protocol = detail.item.protocol
            if protocol and protocol not in candidates:
                candidates.append(protocol)
        candidates = [c for c in candidates if c]

        summaries: list[tuple[SelectedAlarmSummary, bool]] = []
        for group in groups:
            raw = group.get("series_ids")
            originals = [str(s) for s in raw] if isinstance(raw, list) else []
            expanded = _expand_series_ids_with_wildcards(originals)
            member = first_matching_member(expanded, candidates)
            if member is None:
                continue
            features, state, rhythm = self._evidence(group, member, expanded, request.stop)
            summaries.append(
                (
                    SelectedAlarmSummary(
                        group_id=str(group["id"]),
                        module=str(group.get("module")),
                        start_timestamp=group["start_timestamp"],
                        end_timestamp=group.get("end_timestamp"),
                        primary_type=_primary_type(group.get("primary_type")),
                        matching_series_id=member,
                        features=features,
                        state=state,
                        rhythm_anomaly=rhythm,
                    ),
                    True,
                )
            )

        badge_features: dict[str, None] = {}
        badge_state: Literal["NoBounds", "BoundViolation"] | None = None
        for summary, _ in summaries:
            for feature in summary.features:
                badge_features[feature] = None
            if summary.state == "NoBounds":
                badge_state = "NoBounds"
            elif summary.state == "BoundViolation" and badge_state is None:
                badge_state = "BoundViolation"

        items = [summary for summary, _ in summaries[request.offset : request.offset + request.limit]]
        return SelectorAlarmPageResponse(
            items=items,
            total=len(summaries),
            limit=request.limit,
            offset=request.offset,
            has_more=request.offset + len(items) < len(summaries),
            badge=SelectedAlarmBadge(features=list(badge_features), state=badge_state),
        )

    # ---------------------------------------------------------------- internals

    def _detail_service(self, groups: list[dict[str, Any]]) -> SelectorDetailService:
        """Request-local detail service scoped to the already-read groups."""
        base = SelectorDetailService

        class _ScopedDetailService(base):  # type: ignore[valid-type, misc]
            def _alarm_scope(self, request: SelectorDetailRequest) -> list[dict[str, Any]]:
                return [dict(g) for g in groups]

        return _ScopedDetailService(
            self._influx, self._postgres, self._settings, self._aggregation, self._proto_resolver
        )

    def _evidence(
        self,
        group: dict[str, Any],
        member: str,
        expanded: Sequence[str],
        fallback_stop: Any = None,
    ) -> tuple[list[str], Literal["NoBounds", "BoundViolation"] | None, bool]:
        start_raw = group.get("start_timestamp")
        end_raw = group.get("end_timestamp")
        if end_raw is None:
            end_raw = fallback_stop
        if start_raw is None or end_raw is None:
            return [], None, False
        start = _instant(start_raw)
        end = _instant(end_raw)
        modules = _selected_modules(group, expanded)

        features: set[str] = set()
        no_bounds = False
        rhythm = False
        for module in modules:
            result = self._postgres.query_selector_direct_evidence(module, [member], start, end)
            row = result.get(member) if isinstance(result, dict) else None
            if not row:
                continue
            features.update(str(f) for f in row.get("features") or [])
            no_bounds = no_bounds or row.get("state") == "NoBounds"
            rhythm = rhythm or bool(row.get("rhythm_anomaly"))

        if not features:
            window_to = end + _POINT_WIDENING if start == end else end
            for module in modules:
                row = self._postgres.query_selector_review_evidence(
                    module=module,
                    series_id=member,
                    window_from=start,
                    window_to=window_to,
                    feature_map=_FEATURE_MAP,
                )
                if not row:
                    continue
                raw = row.get("features")
                if isinstance(raw, list):
                    features.update(f for f in raw if isinstance(f, str))
                if (
                    row.get("state") == "NoBounds"
                    or row.get("has_bounds") is False
                    or float(row.get("nobounds_count") or 0) > 0
                ):
                    no_bounds = True

        ordered = sorted(features)
        state: Literal["NoBounds", "BoundViolation"] | None = (
            "NoBounds" if no_bounds else ("BoundViolation" if ordered else None)
        )
        return ordered, state, rhythm
