"""A failed historical query must not use the empty-window fallback."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from otalon_api.api.v1.topology import get_topology_graph
from otalon_api.repositories.influx_repo import InfluxRepository
from otalon_api.services.topology_service import TopologyService


def test_topology_propagates_influx_timeout() -> None:
    start = datetime(2026, 11, 30, 23, tzinfo=timezone.utc)
    stop = datetime(2026, 12, 3, 11, tzinfo=timezone.utc)
    influx = InfluxRepository.__new__(InfluxRepository)
    influx.database = "test"
    influx._client = Mock()
    influx._client.query.side_effect = TimeoutError("fixture timeout")
    service = TopologyService(Mock(), influx, SimpleNamespace(netcap_measurement="traffic", netcap_id_tag="uci"))

    with pytest.raises(RuntimeError, match="Historical identifier query failed") as exc:
        service._list_ucis_between(start, stop)
    assert isinstance(exc.value.__cause__, TimeoutError)


@pytest.mark.asyncio
async def test_graph_endpoint_distinguishes_failed_historical_read_from_empty() -> None:
    start = datetime(2026, 11, 30, 23, tzinfo=timezone.utc)
    stop = datetime(2026, 12, 3, 11, tzinfo=timezone.utc)
    influx = InfluxRepository.__new__(InfluxRepository)
    influx.database = "fixture"
    influx._client = Mock()
    influx._client.query.side_effect = TimeoutError("fixture upstream timeout")
    postgres = Mock()
    settings = Mock(netcap_measurement="traffic", netcap_id_tag="uci")
    service = TopologyService(postgres, influx, settings)

    with pytest.raises(HTTPException) as error:
        await get_topology_graph(start, stop, service=service)
    assert error.value.status_code == 500
    assert error.value.detail == "Failed to build topology graph"
    postgres.iter_topology_inventory_batches.assert_not_called()
