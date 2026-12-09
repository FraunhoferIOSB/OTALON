from unittest.mock import Mock

import pandas as pd
import pytest
from fastapi import HTTPException

from otalon_api.api.v1.topology import get_inventory_traffic_presence
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.services.inventory_presence_service import inventory_mac_presence

START = "2026-11-30T23:00:00.123456+00:00"
STOP = "2026-12-03T11:00:00.654321+00:00"
BECKHOFF = "00:01:05:2b:ae:a2"
OTHER = "00:01:05:93:50:9b"


def repository(frame: pd.DataFrame | None = None, error: Exception | None = None) -> InfluxRepository:
    repo = InfluxRepository.__new__(InfluxRepository)
    repo.database = "unit-test"
    repo._client = Mock()
    if error:
        repo._client.query.side_effect = error
    else:
        result = Mock()
        result.to_pandas.return_value = frame if frame is not None else pd.DataFrame(columns=["mac_address"])
        repo._client.query.return_value = result
    return repo


def test_repository_uses_selected_scope_half_open_exact_window_and_normalizes_found_macs() -> None:
    repo = repository(pd.DataFrame({"mac_address": ["00:01:05:2B:AE:A2"]}))

    result = repo.query_inventory_mac_presence([BECKHOFF, OTHER], START, STOP)

    assert result == {BECKHOFF}
    query = repo._client.query.call_args.args[0]
    assert "time >= '2026-11-30T23:00:00.123456+00:00'" in query
    assert "time < '2026-12-03T11:00:00.654321+00:00'" in query
    assert "time <=" not in query
    assert "SELECT DISTINCT" in query
    assert 'LOWER("mac_address") IN' in query
    assert "00:01:05:2b:ae:a2" in query and "00:01:05:93:50:9b" in query
    assert "GROUP BY" not in query
    repo._client.query.assert_called_once_with(query, database="unit-test")


def test_repository_bounds_unique_scope_and_skips_empty_query() -> None:
    repo = repository()
    assert repo.query_inventory_mac_presence([], START, STOP) == set()
    repo._client.query.assert_not_called()

    macs = [f"02:00:00:00:{index // 256:02x}:{index % 256:02x}" for index in range(251)]
    with pytest.raises(ValueError, match="250"):
        repo.query_inventory_mac_presence(macs, START, STOP)
    assert repo.query_inventory_mac_presence(["not-a-mac"], START, STOP) == set()
    with pytest.raises(ValueError, match="timezone"):
        repo.query_inventory_mac_presence([BECKHOFF], "2026-11-30T23:00:00", STOP)
    repo._client.query.assert_not_called()


def test_repository_storage_and_invalid_result_errors_propagate() -> None:
    failing = repository(error=RuntimeError("storage unavailable"))
    with pytest.raises(RuntimeError, match="storage unavailable"):
        failing.query_inventory_mac_presence([BECKHOFF], START, STOP)

    malformed = repository(pd.DataFrame({"wrong_column": [BECKHOFF]}))
    with pytest.raises(ValueError, match="invalid result"):
        malformed.query_inventory_mac_presence([BECKHOFF], START, STOP)


def test_service_marks_successful_empty_result_absent_and_invalid_identity_unknown() -> None:
    repo = Mock()
    repo.query_inventory_mac_presence.return_value = set()

    result = inventory_mac_presence(repo, [BECKHOFF, "invalid"], START, STOP)

    assert result["statuses"] == ["absent", "unknown"]
    assert result["checked_macs"] == [BECKHOFF]
    repo.query_inventory_mac_presence.assert_called_once_with([BECKHOFF], START, STOP)


def test_service_maps_found_packet_and_propagates_storage_failure() -> None:
    repo = Mock()
    repo.query_inventory_mac_presence.return_value = {BECKHOFF}
    result = inventory_mac_presence(repo, [BECKHOFF, OTHER], START, STOP)
    assert result["statuses"] == ["present", "absent"]

    repo.query_inventory_mac_presence.side_effect = RuntimeError("storage unavailable")
    with pytest.raises(RuntimeError, match="storage unavailable"):
        inventory_mac_presence(repo, [BECKHOFF], START, STOP)


def test_service_empty_identity_scope_does_not_query() -> None:
    repo = Mock()
    result = inventory_mac_presence(repo, ["invalid", ""], START, STOP)
    assert result["statuses"] == ["unknown", "unknown"]
    assert result["checked_macs"] == []
    repo.query_inventory_mac_presence.assert_not_called()


def test_router_returns_only_success_envelope_and_maps_validation_and_storage_errors() -> None:
    repo = Mock()
    repo.query_inventory_mac_presence.return_value = {BECKHOFF}
    response = get_inventory_traffic_presence([BECKHOFF], START, STOP, repo)
    assert response == {
        "start": START,
        "stop": STOP,
        "present_macs": [BECKHOFF],
        "checked_macs": [BECKHOFF],
    }

    with pytest.raises(HTTPException) as invalid:
        get_inventory_traffic_presence([BECKHOFF], "2026-11-30T23:00:00", STOP, repo)
    assert invalid.value.status_code == 400

    with pytest.raises(HTTPException) as too_many:
        get_inventory_traffic_presence([BECKHOFF] * 251, START, STOP, repo)
    assert too_many.value.status_code == 400

    repo.query_inventory_mac_presence.side_effect = RuntimeError("storage unavailable")
    with pytest.raises(HTTPException) as failed:
        get_inventory_traffic_presence([BECKHOFF], START, STOP, repo)
    assert failed.value.status_code == 500
