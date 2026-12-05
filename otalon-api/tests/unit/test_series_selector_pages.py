"""Isolated selector schema and Influx page tests.

SQL-shape assertions here are MOCKS, not evidence of Influx dialect execution.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pandas as pd
import pytest
from pydantic import ValidationError

from otalon_api.api.schemas.timeseries import (
    SelectedAlarmBadge,
    SelectorAlarmPageRequest,
    SelectorDetailRequest,
    SelectorItem,
    SelectorPageRequest,
    SelectorPageResponse,
)
from otalon_api.repositories.influx_repo import InfluxRepository

START = "2026-11-30T23:00:00Z"
STOP = "2026-12-01T23:30:00Z"

# Synthetic copy of the approved dictionary envelope. Keeping it embedded
# makes this test independent of private runtime fixtures in a clean checkout.
JOINED_RESULT_FIXTURE = {
    "columns": ["total", "series_id"],
    "records": [
        {"total": 3, "series_id": "02:00:00:00:00:01"},
        {"total": 3, "series_id": "02:00:00:00:00:02"},
    ],
    "empty_offset_records": [{"total": 3, "series_id": None}],
    "zero_population_records": [{"total": 0, "series_id": None}],
}


def _repo_with_rows(rows: list[dict[str, object]]) -> tuple[InfluxRepository, MagicMock]:
    """Build a repository around a fake client that returns supplied rows."""
    client = MagicMock()
    result = MagicMock()
    result.to_pandas.return_value = pd.DataFrame(rows, columns=JOINED_RESULT_FIXTURE["columns"])
    client.query.return_value = result
    repo = object.__new__(InfluxRepository)
    repo._client = client
    repo.database = "synthetic"
    return repo, client


def _item(**overrides: object) -> SelectorItem:
    """Return a fully shaped compact response row for schema checks."""
    values: dict[str, object] = {
        "module": "mac_traffic",
        "series_id": "02:00:00:00:00:01",
        "timeseries_id": None,
        "series_display": None,
        "display_label": "Synthetic device",
        "presence": "silent",
        "profiled": False,
        "has_frequency_profile": False,
        "state": "normal",
        "is_wildcard": False,
        "member_count": 1,
        "collapsed_port_count": None,
        "rule_trained": False,
        "source_ip": None,
        "source_mac": None,
        "destination_ip": None,
        "destination_mac": None,
        "source_label": None,
        "destination_label": None,
        "protocol": None,
        "port": None,
        "name": None,
        "ip": None,
    }
    values.update(overrides)
    return SelectorItem.model_validate(values)


def test_selector_schema_defaults_source_filters_and_time_policy() -> None:
    request = SelectorPageRequest.model_validate({"source": "mac_traffic", "start": START, "stop": STOP})
    assert request.limit == 50
    assert request.offset == 0
    assert request.direction == "asc"
    assert request.fields == []
    assert (
        SelectorPageRequest.model_validate({"source": "conn", "start": "2026-01-01", "stop": "2026-01-02"}).start.tzinfo
        is None
    )

    invalid: list[dict[str, object]] = [
        {"limit": 0},
        {"limit": 251},
        {"offset": -1},
        {"source": "other"},
        {"source": "mac_traffic", "source_q": "device"},
        {"source": "proto_traffic", "destination_q": "port"},
        {"source": "mac_traffic", "sort": "destination"},
        {"source": "conn", "direction": "down"},
        {"source": "conn", "fields": ["out_total_packets"]},
        {"source": "mac_traffic", "fields": ["packet_count"]},
        {"source": "proto_traffic", "fields": ["proto_conn_count" for _ in range(33)]},
        {"source": "conn", "q": "x" * 201},
        {"start": STOP, "stop": START},
        {"alarm_group_id": "not-a-uuid"},
    ]
    for overrides in invalid:
        params: dict[str, object] = {"source": "conn", "start": START, "stop": STOP}
        params.update(overrides)
        with pytest.raises(ValidationError):
            SelectorPageRequest.model_validate(params)

    with pytest.raises(ValidationError):
        SelectorDetailRequest.model_validate(
            {"source": "proto_traffic", "series_id": "x" * 513, "start": START, "stop": STOP}
        )
    with pytest.raises(ValidationError):
        SelectorAlarmPageRequest.model_validate(
            {"source": "mac_traffic", "series_id": "mac", "start": START, "stop": STOP, "offset": -1}
        )
    with pytest.raises(ValidationError):
        SelectorAlarmPageRequest.model_validate(
            {
                "source": "mac_traffic",
                "series_id": "mac",
                "start": START,
                "stop": STOP,
                "alarm_group_ids": ["not-a-uuid"],
            }
        )
    alarm_page = SelectorAlarmPageRequest.model_validate(
        {"source": "mac_traffic", "series_id": "mac", "start": START, "stop": STOP}
    )
    assert alarm_page.limit == 100


def test_selector_schema_page_caps_and_response_nullable_shape() -> None:
    assert (
        SelectorPageRequest.model_validate({"source": "conn", "start": START, "stop": STOP, "limit": 250}).limit == 250
    )
    with pytest.raises(ValidationError):
        SelectorPageRequest.model_validate({"source": "conn", "start": START, "stop": STOP, "limit": 251})
    with pytest.raises(ValidationError):
        SelectorAlarmPageRequest.model_validate(
            {"source": "conn", "series_id": "x", "start": START, "stop": STOP, "limit": 501}
        )

    item = _item()
    assert item.timeseries_id is None
    assert item.is_wildcard is False
    assert item.rule_trained is False
    with pytest.raises(ValidationError):
        _item(rule_trained=None)
    response = SelectorPageResponse.model_validate(
        {
            "items": [item],
            "total": 1,
            "limit": 50,
            "offset": 0,
            "has_more": False,
            "source": "mac_traffic",
            "start": START,
            "stop": STOP,
            "silent_profiled_total": 0,
            "work_scope": "database_page",
        }
    )
    assert response.items[0].collapsed_port_count is None
    assert SelectedAlarmBadge(features=[], state=None).state is None


_REQUEST_SCHEMAS: list[type[SelectorPageRequest] | type[SelectorDetailRequest] | type[SelectorAlarmPageRequest]] = [
    SelectorPageRequest,
    SelectorDetailRequest,
    SelectorAlarmPageRequest,
]

# (start, stop, expected_valid). Naive values use the established Europe/Berlin
# conversion (December: UTC+01:00), so naive 13:00:00 == 12:00:00Z.
_TIME_ORDER_CASES: list[tuple[str, str, bool]] = [
    # Fractional seconds inside one second: forward valid, reversed invalid.
    ("2026-12-01T12:00:00Z", "2026-12-01T12:00:00.500Z", True),
    ("2026-12-01T12:00:00.500Z", "2026-12-01T12:00:00Z", False),
    # Equal endpoints, with and without fractions, are rejected.
    ("2026-12-01T12:00:00Z", "2026-12-01T12:00:00Z", False),
    ("2026-12-01T12:00:00.500Z", "2026-12-01T12:00:00.500Z", False),
    # Multiple fractional precisions.
    ("2026-12-01T12:00:00.1Z", "2026-12-01T12:00:00.12Z", True),
    ("2026-12-01T12:00:00.12Z", "2026-12-01T12:00:00.1Z", False),
    ("2026-12-01T12:00:00.123456Z", "2026-12-01T12:00:00.123457Z", True),
    ("2026-12-01T12:00:00.123457Z", "2026-12-01T12:00:00.123456Z", False),
    ("2026-12-01T12:00:00.500Z", "2026-12-01T12:00:00.5000Z", False),
    # Aware UTC and equivalent different offsets.
    ("2026-12-01T12:00:00Z", "2026-12-01T12:00:01Z", True),
    ("2026-12-01T12:00:00Z", "2026-12-01T13:00:00+01:00", False),
    ("2026-12-01T12:00:00.500Z", "2026-12-01T07:00:00.500-05:00", False),
    ("2026-12-01T13:00:00+01:00", "2026-12-01T12:00:00.500Z", True),
    ("2026-12-01T12:00:00.500Z", "2026-12-01T13:00:00+01:00", False),
    ("2026-12-01T12:00:00+05:00", "2026-12-01T12:00:00Z", True),
    ("2026-12-01T12:00:00Z", "2026-12-01T12:00:00+05:00", False),
    # Naive local (Europe/Berlin) values.
    ("2026-12-01T13:00:00", "2026-12-01T13:00:00.500", True),
    ("2026-12-01T13:00:00.500", "2026-12-01T13:00:00", False),
    ("2026-12-01T13:00:00", "2026-12-01T13:00:00", False),
    # Mixed aware and naive under the same conversion.
    ("2026-12-01T12:00:00Z", "2026-12-01T13:00:00.500", True),
    ("2026-12-01T13:00:00.500", "2026-12-01T12:00:00Z", False),
    ("2026-12-01T12:00:00Z", "2026-12-01T13:00:00", False),
    ("2026-12-01T13:00:00", "2026-12-01T12:00:00Z", False),
    ("2026-12-01T13:00:00", "2026-12-01T12:00:00.500Z", True),
]


@pytest.mark.parametrize("schema", _REQUEST_SCHEMAS)
@pytest.mark.parametrize(("start", "stop", "valid"), _TIME_ORDER_CASES)
def test_selector_time_order_compares_instants_not_strings(
    schema: type[SelectorPageRequest] | type[SelectorDetailRequest] | type[SelectorAlarmPageRequest],
    start: str,
    stop: str,
    valid: bool,
) -> None:
    params: dict[str, object] = {"source": "conn", "start": start, "stop": stop}
    if schema is not SelectorPageRequest:
        params["series_id"] = "series"
    if valid:
        schema.model_validate(params)
    else:
        with pytest.raises(ValidationError, match="start must be earlier than stop"):
            schema.model_validate(params)


def test_joined_result_fixture_has_dictionary_envelope_and_true_empty_page_total() -> None:
    envelope = JOINED_RESULT_FIXTURE
    assert isinstance(envelope, dict)
    assert isinstance(envelope["records"], list)
    assert isinstance(envelope["empty_offset_records"], list)
    assert isinstance(envelope["zero_population_records"], list)

    repo, _ = _repo_with_rows(envelope["records"])
    page = repo.query_selector_distinct_page(
        measurement="mac_traffic", id_tag="mac_address", start=START, stop=STOP, limit=2
    )
    assert page.items == ["02:00:00:00:00:01", "02:00:00:00:00:02"]
    assert page.total == 3
    assert page.has_more is True

    repo, _ = _repo_with_rows(envelope["empty_offset_records"])
    empty_page = repo.query_selector_distinct_page(
        measurement="mac_traffic", id_tag="mac_address", start=START, stop=STOP, limit=2, offset=8
    )
    assert empty_page.items == []
    assert empty_page.total == 3
    assert empty_page.has_more is False

    repo, _ = _repo_with_rows(envelope["zero_population_records"])
    zero_page = repo.query_selector_distinct_page(
        measurement="mac_traffic", id_tag="mac_address", start=START, stop=STOP, limit=2
    )
    assert zero_page.items == []
    assert zero_page.total == 0
    assert zero_page.has_more is False


def test_mock_sql_global_filters_normalization_aggregate_and_safe_paging() -> None:
    rows = [{"total": 1, "series_id": "O'Reilly-MAC"}]
    repo, client = _repo_with_rows(rows)
    repo.query_selector_distinct_page(
        measurement="mac_traffic",
        id_tag="mac_address",
        start=START,
        stop=STOP,
        nonzero=True,
        fields=["out_total_packets", "out_total_volume"],
        q="a%_'",
        allowed_ids=["O'Reilly-MAC", ""],
        excluded_ids=["skip'MAC"],
        limit=1,
        offset=4,
    )
    sql = client.query.call_args.args[0]
    assert "time >= '2026-11-30T23:00:00Z'" in sql
    assert "time <= '2026-12-01T23:30:00Z'" in sql
    assert 'GROUP BY "mac_address"' in sql
    assert 'COALESCE(SUM("out_total_packets"), 0)' in sql
    assert 'COALESCE(SUM("out_total_volume"), 0)' in sql
    assert "POSITION(LOWER('a%_''') IN LOWER(series_id)) > 0" in sql
    assert "TRIM(CAST(original_id AS VARCHAR))" in sql
    assert sql.index('GROUP BY "mac_address"') < sql.index("TRIM(CAST(original_id AS VARCHAR))")
    assert "POSITION(LOWER('a%_''') IN LOWER(series_id)) > 0" in sql
    assert "series_id IN ('O''Reilly-MAC')" in sql
    assert "series_id NOT IN ('skip''MAC')" in sql
    assert sql.index("eligible AS") < sql.index("counted AS") < sql.index("paged AS")
    assert "LIMIT 1 OFFSET 4" in sql


def test_mock_sql_no_fields_is_nonzero_noop_and_empty_filters_are_explicit() -> None:
    repo, client = _repo_with_rows([{"total": 0, "series_id": None}])
    repo.query_selector_distinct_page(
        measurement="proto_traffic",
        id_tag="protocol",
        start=START,
        stop=STOP,
        nonzero=True,
        fields=[],
        allowed_ids=[],
        excluded_ids=[],
        direction="desc",
        limit=5,
    )
    sql = client.query.call_args.args[0]
    assert "GROUP BY" not in sql
    assert "SUM(" not in sql
    assert " AND FALSE)" in sql
    assert "NOT IN" not in sql
    assert "ORDER BY series_id DESC" in sql
    assert "LIMIT 5 OFFSET 0" in sql


@pytest.mark.parametrize(
    "kwargs",
    [
        {"measurement": 'mac_traffic"; DROP TABLE x', "id_tag": "mac_address"},
        {"measurement": "mac_traffic", "id_tag": "mac_address; DROP"},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "fields": ["unsafe"]},
        {"measurement": "network_metrics", "id_tag": "uci", "fields": ["packet_count;DROP"]},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "limit": 0},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "limit": 251},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "offset": -1},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "direction": "sideways"},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "q": "x" * 201},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "allowed_ids": ["x" * 513]},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "start": "2026-01-01'; DROP"},
        {"measurement": "mac_traffic", "id_tag": "mac_address", "offset": 1.5},
    ],
)
def test_invalid_identifiers_fields_and_values_are_rejected_before_query(kwargs: dict[str, object]) -> None:
    repo, client = _repo_with_rows([])
    params: dict[str, object] = {
        "measurement": "mac_traffic",
        "id_tag": "mac_address",
        "start": START,
        "stop": STOP,
    }
    params.update(kwargs)
    with pytest.raises(ValueError):
        repo.query_selector_distinct_page(**params)  # type: ignore[arg-type]
    client.query.assert_not_called()


def test_mock_query_failure_propagates_without_empty_success() -> None:
    repo, client = _repo_with_rows([])
    client.query.side_effect = RuntimeError("synthetic Influx failure")
    with pytest.raises(RuntimeError, match="synthetic Influx failure"):
        repo.query_selector_distinct_page(measurement="mac_traffic", id_tag="mac_address", start=START, stop=STOP)
