"""Bounded-series schema, service, resolver and generated-query contracts."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, cast

from otalon_api.api.schemas.operations import (
    BoundSeriesSummary,
    BoundSeriesSummaryResponse,
)
from otalon_api.domain.netcap.models import proto_series_hash
from otalon_api.domain.netcap.proto_resolver import ProtoHashResolver
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.detection_readiness_service import DetectionReadinessService


class _Vocabulary:
    def __init__(self, values: list[str]) -> None:
        self.values = values
        self.calls = 0
        self.scoped_needles: list[str] = []

    def query_distinct_tags(self, *, measurement: str, tag: str) -> list[str]:
        assert measurement == "proto_traffic"
        assert tag == "protocol"
        self.calls += 1
        return self.values

    def query_matching_protocols(self, needle: str) -> list[str]:
        self.scoped_needles.append(needle)
        return [value for value in self.values if needle.lower() in value.lower()]


class _RecordingPostgres:
    def __init__(self, rows: list[dict[str, Any]], total: int | None = None) -> None:
        self.rows = rows
        self.total = total
        self.calls: list[dict[str, Any]] = []

    def query_bounded_series_view(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if kwargs["view"] == "summary":
            return {
                "total": 3,
                "no_bounds": 1,
                "bound_violation": 1,
                "ok_count": 1,
                "event_count": 5,
                "nobounds_count": 3,
            }
        return {"total": self.total if self.total is not None else len(self.rows), "items": self.rows}

    def query_bounded_series_detail(self, **kwargs: Any) -> dict[str, Any] | None:
        self.calls.append(kwargs)
        return {
            "item": {
                "module": kwargs["module"],
                "series_id": kwargs["series_id"],
                "state": "BoundViolation",
                "has_bounds": True,
                "violation_count": 4,
                "nobounds_count": 0,
                "affected_features": ["packet_count", "total_volume"],
                "ok": False,
            },
            "lower_bounds": {"packet_count": 1, "total_volume": 2},
            "upper_bounds": {"packet_count": 10, "total_volume": 20},
            "feature_event_counts": {"packet_count": 3, "total_volume": 2},
        }

    def query_bounded_series_events(self, **kwargs: Any) -> dict[str, Any] | None:
        self.calls.append(kwargs)
        items = (
            [
                {
                    "event_id": "event-1200",
                    "ts": datetime(2026, 12, 1, tzinfo=timezone.utc),
                    "type": "BoundViolation",
                    "features": ["packet_count"],
                }
            ]
            if kwargs["offset"] == 1200
            else []
        )
        return {"total": 1201, "items": items}


def _service(postgres: Any, resolver: Any = None) -> DetectionReadinessService:
    return DetectionReadinessService(
        cast(PostgresRepository, postgres), "/missing/config.json", "/missing/models", proto_resolver=resolver
    )


def test_protocol_display_search_is_global_and_literal_before_page() -> None:
    matching_protocol = "Ethernet:IPv4:TCP%_custom"
    vocabulary = _Vocabulary(["Ethernet:ARP", matching_protocol, "Ethernet:IPv4:UDP"])
    resolver = ProtoHashResolver(cast(Any, vocabulary))
    postgres = _RecordingPostgres(
        [
            {
                "module": "proto_traffic",
                "series_id": proto_series_hash(matching_protocol),
                "state": "BoundViolation",
                "has_bounds": True,
                "violation_count": 1,
                "nobounds_count": 0,
                "affected_features": ["proto_total_packets"],
                "ok": False,
            }
        ],
        total=52,
    )

    result = _service(postgres, resolver).bounded_series_page(
        module=None,
        states=["NoBounds", "BoundViolation"],
        since=None,
        until=None,
        query="IPv4:TCP%_",
        sort="latest_event_ts",
        direction="desc",
        limit=1,
        offset=50,
    )

    assert result["items"][0]["series_display"] == matching_protocol
    assert result["total"] == 52
    assert result["has_more"] is True
    call = postgres.calls[0]
    assert call["modules"] == ["conn", "mac_traffic", "proto_traffic"]
    assert call["states"] == ["NoBounds", "BoundViolation"]
    assert call["protocol_hashes"] == [proto_series_hash(matching_protocol)]
    assert call["query"] == "IPv4:TCP\\%\\_"
    assert vocabulary.scoped_needles == ["IPv4:TCP%_"]
    # Rendering the returned hash still needs the ordinary complete vocabulary.
    # The scoped search result must not pretend to be a complete resolver cache.
    assert vocabulary.calls == 1
    assert call["feature_map"]["conn"] == [
        "packet_count",
        "total_volume",
        "mean_packet_size",
        "min_packet_size",
        "max_packet_size",
        "std_packet_size",
        "mean_interarrival_time",
        "min_interarrival_time",
        "max_interarrival_time",
        "std_interarrival_time",
    ]


def test_summary_cards_ignore_state_filter_and_groups_keep_full_totals() -> None:
    postgres = _RecordingPostgres([])
    service = _service(postgres)

    summary = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=0,
        view="summary",
    )
    assert summary == {
        "total": 3,
        "state_counts": {"NoBounds": 1, "BoundViolation": 1, "OK": 1},
        "event_count": 5,
        "nobounds_count": 3,
    }
    assert postgres.calls[0]["states"] is None

    class _BadSummaryPostgres(_RecordingPostgres):
        def query_bounded_series_view(self, **kwargs: Any) -> dict[str, Any]:
            return {
                "total": 3,
                "no_bounds": 1,
                "bound_violation": 1,
                "ok_count": 0,
            }

    bad_summary_pg = _BadSummaryPostgres([])
    try:
        _service(bad_summary_pg).bounded_series_page(
            module="conn",
            states=None,
            since=None,
            until=None,
            query=None,
            sort="state",
            direction="asc",
            limit=50,
            offset=0,
            view="summary",
        )
    except RuntimeError as exc:
        assert "does not match state counts" in str(exc)
    else:
        raise AssertionError("inconsistent snapshot summary must not fabricate success")

    class _GroupsPostgres(_RecordingPostgres):
        def query_bounded_series_view(self, **kwargs: Any) -> dict[str, Any]:
            return {
                "total": 1,
                "items": [
                    {
                        "module": "conn",
                        "state": "NoBounds",
                        "series_count": 20,
                        "event_count": 50,
                        "nobounds_count": 50,
                        "latest_event_ts": None,
                    }
                ],
            }

    groups = _service(_GroupsPostgres([])).bounded_series_page(
        module=None,
        states=["NoBounds"],
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=50,
        view="groups",
    )
    assert groups["items"][0]["series_count"] == 20
    assert groups["items"][0]["event_count"] == 50
    assert groups["total"] == 1
    assert groups["has_more"] is False


def test_detail_and_event_pages_are_exact_and_keep_truthful_counts() -> None:
    postgres = _RecordingPostgres([])
    service = _service(postgres)
    detail = service.bounded_series_detail(module="conn", series_id="one/two/three", since=None, until=None)
    assert detail is not None
    assert detail["current_bounds"] == {
        "lower_bounds": {"packet_count": 1, "total_volume": 2},
        "upper_bounds": {"packet_count": 10, "total_volume": 20},
    }
    assert detail["feature_event_counts"] == {
        "packet_count": 3,
        "total_volume": 2,
        "mean_packet_size": 0,
        "min_packet_size": 0,
        "max_packet_size": 0,
        "std_packet_size": 0,
        "mean_interarrival_time": 0,
        "min_interarrival_time": 0,
        "max_interarrival_time": 0,
        "std_interarrival_time": 0,
    }
    assert detail["feature_event_counts"]["std_interarrival_time"] == 0
    assert "timeline" not in detail["item"]

    events = service.bounded_series_events(
        module="conn", series_id="one/two/three", since=None, until=None, limit=100, offset=1200
    )
    assert events == {
        "module": "conn",
        "series_id": "one/two/three",
        "items": [
            {
                "event_id": "event-1200",
                "ts": datetime(2026, 12, 1, tzinfo=timezone.utc),
                "type": "BoundViolation",
                "features": ["packet_count"],
            }
        ],
        "total": 1201,
        "limit": 100,
        "offset": 1200,
        "has_more": False,
    }
    assert len(postgres.calls) == 2
    assert [call["series_id"] for call in postgres.calls] == ["one/two/three", "one/two/three"]


def test_trained_row_without_events_remains_ok_and_no_bounds_aggregates_all_types() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    trained = {
        "module": "conn",
        "series_id": "trained-zero-event",
        "state": "OK",
        "has_bounds": True,
        "violation_count": 0,
        "nobounds_count": 0,
        "latest_event_ts": None,
        "latest_event_type": None,
        "affected_features": [],
        "last_trained_at": now,
        "ok": True,
    }
    no_bounds = {
        "module": "conn",
        "series_id": "untrained-multiple-types",
        "state": "NoBounds",
        "has_bounds": False,
        "violation_count": 3,
        "nobounds_count": 3,
        "latest_event_ts": now,
        "latest_event_type": "NoBounds",
        "affected_features": ["packet_count", "total_volume"],
        "last_trained_at": None,
        "ok": False,
    }
    service = _service(_RecordingPostgres([trained, no_bounds]))
    page = service.bounded_series_page(
        module="conn",
        states=["OK", "NoBounds"],
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=0,
    )
    assert page["items"][0]["state"] == "OK"
    assert page["items"][0]["violation_count"] == 0
    assert page["items"][1]["violation_count"] == page["items"][1]["nobounds_count"] == 3
    assert "timeline" not in page["items"][0]


def test_existing_feature_extraction_precedence_uses_real_json_shapes() -> None:
    extract = DetectionReadinessService._violated_features
    assert extract({"violated_features": [], "violated_feature_details": {"ignored": {}}}) == []
    assert extract({"violated_features": ["a", "", "a", "b"]}) == ["a", "b"]
    assert extract({"violated_features": " a, b, ,a "}) == ["a", "b"]
    assert extract({"violated_features": None, "violated_feature_details": {"real": {}, "": {}}}) == ["real"]
    assert extract({"violated_features": None, "violated_feature_details": None}) == []


def test_resolver_matching_uses_cache_ttl_and_keeps_raw_fallback_on_failure() -> None:
    vocabulary = _Vocabulary(["Ethernet:IPv4:TCP", "Ethernet:ARP"])
    resolver = ProtoHashResolver(cast(Any, vocabulary), ttl_seconds=60)
    # Cold cache: scoped lookups only; the partial result never completes the cache.
    matching = resolver.matching_hashes("ipv4:tcp")
    assert matching == [proto_series_hash("Ethernet:IPv4:TCP")]
    assert vocabulary.calls == 0
    assert vocabulary.scoped_needles == ["ipv4:tcp"]
    assert resolver._cache == {} and resolver._last_refresh == 0.0

    # A complete cache within TTL answers without any further lookup.
    resolver.refresh()
    assert vocabulary.calls == 1
    assert resolver.matching_hashes("ARP") == [proto_series_hash("Ethernet:ARP")]
    assert vocabulary.calls == 1
    assert vocabulary.scoped_needles == ["ipv4:tcp"]

    class BrokenVocabulary:
        def query_distinct_tags(self, **_kwargs: Any) -> list[str]:
            raise RuntimeError("synthetic lookup unavailable")

        def query_matching_protocols(self, _needle: str) -> list[str]:
            raise RuntimeError("synthetic lookup unavailable")

    broken = ProtoHashResolver(cast(Any, BrokenVocabulary()))
    assert broken.matching_hashes("TCP") == []
    raw_hash = proto_series_hash("Ethernet:IPv4:TCP")
    assert broken.resolve(raw_hash) == raw_hash


def test_sql_page_query_is_parameterized_global_and_compact() -> None:
    repository = object.__new__(PostgresRepository)
    calls: list[tuple[str, dict[str, Any]]] = []

    def execute(sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        assert params is not None
        calls.append((sql, params))
        rows = [
            {
                "module": "conn",
                "series_id": f"series-{index}",
                "state": "OK",
                "has_bounds": True,
                "violation_count": 0,
                "nobounds_count": 0,
                "affected_features": [],
                "ok": True,
            }
            for index in range(min(params["limit"], 50))
        ]
        return [{"total": 100000, "items": json.dumps(rows)}]

    repository._execute_query = execute  # type: ignore[method-assign]
    result = repository.query_bounded_series_view(
        modules=["conn", "mac_traffic", "proto_traffic"],
        window_from=datetime(2026, 12, 1, tzinfo=timezone.utc),
        window_to=datetime(2026, 12, 2, tzinfo=timezone.utc),
        feature_map={"conn": ["packet_count"]},
        query="a%_",
        protocol_hashes=["hash-for-off-page-label"],
        states=["NoBounds", "BoundViolation"],
        sort="latest_event_ts",
        direction="desc",
        limit=50,
        offset=99950,
    )
    sql, params = calls[0]
    assert len(calls) == 1
    assert len(json.loads(result["items"])) == 50
    assert "source_selection" in sql and "selected_bounds" in sql
    assert "no_bounds_aggregate" in sql and "NOT EXISTS" in sql
    array_precedence = sql.index("WHEN jsonb_typeof(source.feature_json) = 'array' THEN to_jsonb(ARRAY(")
    string_precedence = sql.index("WHEN jsonb_typeof(source.feature_json) = 'string' THEN")
    details_fallback = sql.index("WHEN jsonb_typeof(source.details_json) = 'object' THEN COALESCE")
    assert array_precedence < string_precedence < details_fallback
    assert "WHEN jsonb_typeof(source.feature_json) IN ('array', 'string') THEN NULL::jsonb" in sql
    assert "source.details_json <> '{}'::jsonb THEN source.details_json" in sql
    assert "ORDER BY latest_event_ts IS NULL ASC, latest_event_ts DESC, module ASC, series_id ASC" in sql
    assert "LIMIT %(limit)s OFFSET %(offset)s" in sql
    assert params["query"] == "a%_"
    assert params["protocol_hashes"] == ["hash-for-off-page-label"]
    assert params["states"] == ["NoBounds", "BoundViolation"]
    assert params["offset"] == 99950
    assert "LIKE" in sql and "ESCAPE '" + chr(92) + "'" in sql
    assert "a%_" not in sql


def test_page_empty_offset_preserves_sql_total_and_tie_breakers() -> None:
    repository = object.__new__(PostgresRepository)
    captured: list[str] = []

    def execute(sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        assert params is not None
        assert params["offset"] == 500
        captured.append(sql)
        return [{"total": 4, "items": []}]

    repository._execute_query = execute  # type: ignore[method-assign]
    result = repository.query_bounded_series_view(
        modules=["conn"],
        window_from=None,
        window_to=None,
        feature_map={"conn": ["packet_count"]},
        query=None,
        protocol_hashes=[],
        states=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=500,
    )
    assert result == {"total": 4, "items": []}
    assert "module ASC, series_id ASC" in captured[0]
    assert "LIMIT %(limit)s OFFSET %(offset)s" in captured[0]


def test_alias_choice_precedes_exact_key_and_canonical_antijoin_is_separate() -> None:
    repository = object.__new__(PostgresRepository)
    calls: list[tuple[str, dict[str, Any]]] = []

    def execute(sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        assert params is not None
        calls.append((sql, params))
        return [{"total": 0, "items": []}]

    repository._execute_query = execute  # type: ignore[method-assign]
    repository.query_bounded_series_view(
        modules=["conn"],
        window_from=None,
        window_to=None,
        feature_map={"conn": ["packet_count"]},
        query="not-present",
        protocol_hashes=[],
        states=["OK"],
        limit=50,
        offset=0,
    )
    page_sql, page_params = calls[0]
    assert "WHEN EXISTS (SELECT 1 FROM bounds b WHERE b.module = requested.module)" in page_sql
    assert "WHEN requested.alias_module IS NOT NULL AND EXISTS" in page_sql
    assert page_sql.index("source_selection AS") < page_sql.index("selected_bounds AS")
    assert page_sql.index("selected_bounds AS") < page_sql.index("filtered AS")
    assert "WHERE canonical.module = a.module AND canonical.series_id = a.series_id" in page_sql
    assert "selected.requested_module = a.module AND selected.series_id = a.series_id" in page_sql
    assert page_params["modules"] == ["conn"]
    assert page_params["query"] == "not-present"
    assert page_params["states"] == ["OK"]


def test_exact_detail_and_event_sql_are_single_exact_key_reads() -> None:
    repository = object.__new__(PostgresRepository)
    calls: list[tuple[str, dict[str, Any]]] = []

    def execute(sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        assert params is not None
        calls.append((sql, params))
        if "event_page AS" in sql:
            event_items = [
                {
                    "event_id": f"event-{index}",
                    "ts": datetime(2026, 12, 1, tzinfo=timezone.utc),
                    "type": "BoundViolation",
                    "features": ["packet_count"],
                }
                for index in range(params["limit"])
            ]
            return [{"total": 1201, "items": event_items}]
        return [{"item": {}, "total": 0, "items": []}]

    repository._execute_query = execute  # type: ignore[method-assign]
    repository.query_bounded_series_detail(
        module="conn",
        series_id="uci/with/slashes",
        window_from=None,
        window_to=None,
        feature_map={"conn": ["packet_count"]},
    )
    event_page = repository.query_bounded_series_events(
        module="conn",
        series_id="uci/with/slashes",
        window_from=None,
        window_to=None,
        feature_map={"conn": ["packet_count"]},
        limit=500,
        offset=1000,
    )
    assert len(calls) == 2
    detail_sql, detail_params = calls[0]
    events_sql, event_params = calls[1]
    assert "SELECT * FROM population WHERE module = %(module)s AND series_id = %(series_id)s" in detail_sql
    assert "to_jsonb(exact_item) - 'lower_bounds' - 'upper_bounds'" in detail_sql
    assert "feature_counts" in detail_sql
    assert "ORDER BY ts DESC, event_sort_id ASC" in events_sql
    assert "LIMIT %(limit)s OFFSET %(offset)s" in events_sql
    assert detail_params["series_id"] == event_params["series_id"] == "uci/with/slashes"
    assert detail_params["modules"] == ["conn"]
    assert "CASE WHEN module = 'conn' THEN 'netcap' ELSE NULL END AS alias_module" in detail_sql
    assert "WHEN EXISTS (SELECT 1 FROM bounds b WHERE b.module = requested.module)" in detail_sql
    assert event_params["limit"] == 500 and event_params["offset"] == 1000
    assert "event_page AS" in events_sql
    assert "event_count.total" in events_sql
    assert len(calls[1][1]["feature_map"]) > 0
    assert event_page is not None
    assert event_page["total"] == 1201
    assert len(event_page["items"]) == 500


def test_generated_population_only_returns_page_sized_summary_rows() -> None:
    repository = object.__new__(PostgresRepository)
    materialized: list[dict[str, Any]] = []
    query_count = 0

    def execute(sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        nonlocal query_count
        assert params is not None
        query_count += 1
        rows: list[dict[str, Any]] = [
            {
                "module": "conn",
                "series_id": f"generated-{index}",
                "state": "OK",
                "has_bounds": True,
                "violation_count": 0,
                "nobounds_count": 0,
                "latest_event_ts": None,
                "latest_event_type": None,
                "affected_features": [],
                "last_trained_at": None,
                "ok": True,
            }
            for index in range(params["limit"])
        ]
        materialized.extend(rows)
        return [{"total": 100000, "items": rows}]

    repository._execute_query = execute  # type: ignore[method-assign]
    service = _service(repository)
    page_result = service.bounded_series_page(
        module="conn",
        states=None,
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=500,
    )
    page = page_result["items"]
    assert page_result["total"] == 100000
    assert len(page) == 50
    assert len(materialized) == 50
    assert query_count == 1
    assert all("timeline" not in item and "current_bounds" not in item for item in page)
    assert all("timeline_events" not in item and "event_array" not in item for item in page)


def test_bounded_service_does_not_call_legacy_population_or_write_methods() -> None:
    class ReadOnlySpy(_RecordingPostgres):
        def __init__(self) -> None:
            super().__init__(
                [
                    {
                        "module": "conn",
                        "series_id": "trained-no-events",
                        "state": "OK",
                        "has_bounds": True,
                        "violation_count": 0,
                        "nobounds_count": 0,
                        "latest_event_ts": None,
                        "latest_event_type": None,
                        "affected_features": [],
                        "last_trained_at": None,
                        "ok": True,
                    }
                ]
            )
            self.legacy_and_write_calls: list[str] = []

        def query_bounds(self, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            self.legacy_and_write_calls.append("query_bounds")
            raise AssertionError("bounded page must not load the legacy fleet bounds")

        def query_bound_violations(self, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            self.legacy_and_write_calls.append("query_bound_violations")
            raise AssertionError("bounded page must not issue per-series event reads")

        def correct_bounds(self, *_args: Any, **_kwargs: Any) -> None:
            self.legacy_and_write_calls.append("correct_bounds")
            raise AssertionError("bounded page must be read-only")

    postgres = ReadOnlySpy()
    result = _service(postgres).bounded_series_page(
        module="conn",
        states=["OK"],
        since=None,
        until=None,
        query=None,
        sort="state",
        direction="asc",
        limit=50,
        offset=0,
    )
    assert result["items"][0]["state"] == "OK"
    assert postgres.legacy_and_write_calls == []
    assert len(postgres.calls) == 1


def test_compact_summary_schema_excludes_envelope_and_timeline() -> None:
    item = BoundSeriesSummary.model_validate(
        {
            "module": "conn",
            "series_id": "series-a",
            "state": "OK",
            "has_bounds": True,
            "violation_count": 0,
            "nobounds_count": 0,
            "affected_features": [],
            "ok": True,
            "current_bounds": {"lower_bounds": {"packet_count": 1}},
            "timeline": ["should-not-serialize"],
        }
    )
    assert "current_bounds" not in item.model_dump()
    assert "timeline" not in item.model_dump()
    page = BoundSeriesSummaryResponse(items=[item], total=1, limit=50, offset=0, has_more=False)
    assert page.model_dump()["items"][0]["series_id"] == "series-a"
