"""Pydantic v2 request/response schemas for time-series API endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from otalon_api.domain.netcap.models import ALL_FEATURES, MAC_FEATURES, PROTO_FEATURES
from otalon_api.domain.time.time_policy import ui_to_influx_query_range

SelectorSource = Literal["conn", "mac_traffic", "proto_traffic"]
SelectorState = Literal["normal", "anomaly"]
SelectorWorkScope = Literal["database_page", "global_grouping_scan", "global_metadata_scan"]
SelectorPresence = Literal["live", "silent"]
AlarmEvidenceState = Literal["NoBounds", "BoundViolation"]

_SELECTOR_FEATURES = {
    "conn": frozenset(ALL_FEATURES),
    "mac_traffic": frozenset(MAC_FEATURES),
    "proto_traffic": frozenset(PROTO_FEATURES),
}
_SELECTOR_SORTS = {
    "conn": frozenset({"identity", "state", "source", "destination", "protocol", "port"}),
    "mac_traffic": frozenset({"identity", "state", "name", "ip"}),
    "proto_traffic": frozenset({"identity", "state", "protocol"}),
}


def _validate_selector_time_range(start: datetime, stop: datetime) -> None:
    """Compare selector endpoints under the existing naive/aware time policy."""
    try:
        start_text, stop_text = ui_to_influx_query_range(start, stop)
        # Compare instants, not strings: "...:00Z" sorts after "...:00.500Z".
        start_utc = datetime.fromisoformat(start_text)
        stop_utc = datetime.fromisoformat(stop_text)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("start and stop must be valid selector timestamps") from exc
    if start_utc >= stop_utc:
        raise ValueError("start must be earlier than stop")


def _explicit_empty_scope_marker(value: Any) -> Any:
    """Normalize the wire marker for an explicitly empty alarm-group scope.

    HTTP clients cannot send an empty repeated query parameter, so an explicit empty
    scope arrives as the exact singleton ``['']``. Only that raw list becomes ``[]``;
    every other value (mixed, repeated markers, invalid UUIDs) is left for normal
    UUID validation and fails there.
    """
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], str) and value[0] == "":
        return []
    return value


class SelectorItem(BaseModel):
    """Compact source-equivalent selector row; nullable fields are explicit."""

    module: SelectorSource
    series_id: str
    timeseries_id: str | None
    series_display: str | None
    display_label: str
    presence: SelectorPresence
    profiled: bool
    has_frequency_profile: bool
    state: SelectorState
    is_wildcard: bool
    member_count: int = Field(ge=0)
    collapsed_port_count: int | None
    rule_trained: bool
    source_ip: str | None
    source_mac: str | None
    destination_ip: str | None
    destination_mac: str | None
    source_label: str | None
    destination_label: str | None
    protocol: str | None
    port: str | None
    name: str | None
    ip: str | None


class SelectorPageRequest(BaseModel):
    """Validated filters and page controls for the selector population."""

    source: SelectorSource
    start: datetime
    stop: datetime
    nonzero: bool = False
    fields: list[str] = Field(default_factory=list, max_length=32)
    q: str | None = Field(default=None, max_length=200)
    source_q: str | None = Field(default=None, max_length=200)
    destination_q: str | None = Field(default=None, max_length=200)
    protocol_q: str | None = Field(default=None, max_length=200)
    alarm_group_id: UUID | None = None
    alarm_group_ids: list[UUID] = Field(default_factory=list, max_length=250)
    include_silent_profiled: bool = False
    state: SelectorState | None = None
    sort: str = "identity"
    direction: Literal["asc", "desc"] = "asc"
    limit: int = Field(default=50, ge=1, le=250)
    offset: int = Field(default=0, ge=0)

    @field_validator("alarm_group_ids", mode="before")
    @classmethod
    def normalize_empty_scope_marker(cls, value: Any) -> Any:
        return _explicit_empty_scope_marker(value)

    @model_validator(mode="after")
    def validate_selector_scope(self) -> SelectorPageRequest:
        _validate_selector_time_range(self.start, self.stop)
        if self.sort not in _SELECTOR_SORTS[self.source]:
            raise ValueError(f"sort {self.sort!r} is not valid for source {self.source!r}")
        if self.source != "conn" and any(
            value is not None for value in (self.source_q, self.destination_q, self.protocol_q)
        ):
            raise ValueError("connection column filters are only valid for conn")
        invalid_fields = set(self.fields) - _SELECTOR_FEATURES[self.source]
        if invalid_fields:
            raise ValueError(f"unsupported fields for source {self.source!r}: {sorted(invalid_fields)}")
        return self


class SelectorDetailRequest(BaseModel):
    """Exact-key selector detail request, independent of page filters."""

    source: SelectorSource
    series_id: str = Field(min_length=1, max_length=512)
    start: datetime
    stop: datetime

    @model_validator(mode="after")
    def validate_time_range(self) -> SelectorDetailRequest:
        _validate_selector_time_range(self.start, self.stop)
        return self


class SelectorAlarmPageRequest(BaseModel):
    """Page controls for selected-key alarm evidence."""

    source: SelectorSource
    series_id: str = Field(min_length=1, max_length=512)
    start: datetime
    stop: datetime
    alarm_group_ids: list[UUID] = Field(default_factory=list, max_length=250)
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0)

    @field_validator("alarm_group_ids", mode="before")
    @classmethod
    def normalize_empty_scope_marker(cls, value: Any) -> Any:
        return _explicit_empty_scope_marker(value)

    @model_validator(mode="after")
    def validate_time_range(self) -> SelectorAlarmPageRequest:
        _validate_selector_time_range(self.start, self.stop)
        return self


class SelectorPageResponse(BaseModel):
    """Selector page with source and population-scope disclosure."""

    items: list[SelectorItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=250)
    offset: int = Field(ge=0)
    has_more: bool
    source: SelectorSource
    start: datetime
    stop: datetime
    silent_profiled_total: int = Field(ge=0)
    work_scope: SelectorWorkScope


class SelectorDetailResponse(BaseModel):
    """Exact selector detail result and its population scope."""

    item: SelectorItem
    work_scope: SelectorWorkScope


class SelectedAlarmSummary(BaseModel):
    """One matching alarm group with selected-key evidence only."""

    group_id: str
    module: str
    start_timestamp: datetime
    end_timestamp: datetime | None
    primary_type: str
    matching_series_id: str
    features: list[str]
    state: AlarmEvidenceState | None
    rhythm_anomaly: bool


class SelectedAlarmBadge(BaseModel):
    """Aggregate evidence badge for the explicitly loaded group scope."""

    features: list[str]
    state: AlarmEvidenceState | None


class SelectorAlarmPageResponse(BaseModel):
    """Selected-key alarm page and its loaded-scope badge."""

    items: list[SelectedAlarmSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=500)
    offset: int = Field(ge=0)
    has_more: bool
    badge: SelectedAlarmBadge


class TimeseriesQueryParams(BaseModel):
    """Query parameters for a single UCI timeseries query."""

    uci: str
    start: datetime
    stop: datetime
    features: list[str]
    aggregate: str | None = None
    sample_max_points: int | None = None
    preserve_extrema: bool = True


class TimeseriesDataRow(BaseModel):
    """A single data row in a timeseries response.

    Extra fields are allowed so that dynamic metric columns can be
    included without enumerating them upfront.
    """

    time: str

    model_config = {"extra": "allow"}


class TimeseriesResponse(BaseModel):
    """Response envelope for timeseries query endpoints."""

    uci: str
    start: str
    stop: str
    features: list[str]
    bucket_seconds: int | None = None
    row_count: int
    data: list[dict[str, Any]]


class DataExtentResponse(BaseModel):
    """Available time extent for the primary network metrics measurement."""

    has_data: bool
    first_ts: str | None = None
    last_ts: str | None = None


class IdsQueryParams(BaseModel):
    """Query parameters for UCI identifier listing."""

    start: datetime
    stop: datetime
    nonzero: bool = False
    fields: list[str] | None = None


class IdsResponseItem(BaseModel):
    """Single entry in the IDs response."""

    uci: str
    is_wildcard: bool = False
    member_count: int = 1
    collapsed_port_count: int | None = None
    rule_trained: bool = True
    profiled: bool = True


class IdsResponse(BaseModel):
    """Response envelope for UCI identifier listing."""

    start: str
    stop: str
    nonzero: bool
    count: int
    data: list[IdsResponseItem]


class SiblingItem(BaseModel):
    """A base-key sibling UCI that has non-zero data in the queried window."""

    uci: str
    src_port: str
    dst_port: str


class SiblingsResponse(BaseModel):
    """Response envelope for the base-key sibling lookup.

    Used by the connections page empty-metrics branch to distinguish a
    rotating-port connection (``has_active_sibling=True``) from a genuinely
    inactive one. Siblings share all 7 base-key fields with the queried UCI but
    differ in port, and are restricted to the same window with non-zero data.
    """

    uci: str
    start: str
    stop: str
    has_active_sibling: bool
    count: int
    siblings: list[SiblingItem]


class WildcardQueryParams(BaseModel):
    """Query parameters for wildcard aggregation."""

    wildcard_uci: str
    members: list[str]
    start: datetime
    stop: datetime
    features: list[str]


class FeaturesResponse(BaseModel):
    """Response for available features listing."""

    features: list[str]


class PlotQueryParams(BaseModel):
    """Query parameters for plot-ready timeseries (combined query + aggregate)."""

    uci: str
    start: datetime
    stop: datetime
    features: list[str]
    sample_max_points: int = 500
    preserve_extrema: bool = True


class SourceIdsResponseItem(BaseModel):
    """Single entry in a source-specific IDs response."""

    id: str
    protocol: str | None = None


class SourceIdsResponse(BaseModel):
    """Response envelope for source-specific identifier listing."""

    start: str
    stop: str
    nonzero: bool
    count: int
    data: list[SourceIdsResponseItem]


class SourceTimeseriesResponse(BaseModel):
    """Response envelope for source-specific timeseries query endpoints."""

    series_id: str
    protocol: str | None = None
    start: str
    stop: str
    features: list[str]
    bucket_seconds: int | None = None
    row_count: int
    data: list[dict[str, Any]]
