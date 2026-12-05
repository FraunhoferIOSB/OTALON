"""Synthetic tests for the exact-ID alarm group read (``GET /api/v1/anomalies/groups/{group_id}``).

The REAL :class:`AnomalyService` serializer is exercised throughout; only the repository
(and the optional protocol resolver) are deterministic doubles. The route is reached through
``app.dependency_overrides`` for the service dependency and the real auth middleware is
exercised with patched settings, exactly like the selector route tests. No live database,
credentials or network are used.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock, call, patch
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from otalon_api.api.schemas.anomalies import AnomalyGroupItem
from otalon_api.dependencies import get_anomaly_service
from otalon_api.main import app
from otalon_api.repositories.postgres_repo import PostgresRepository
from otalon_api.services.anomaly_service import AnomalyService, _expand_series_ids_with_wildcards
from otalon_api.settings import Settings

GROUPS = "/api/v1/anomalies/groups"
SENTINEL = "SENTINEL_PRIVATE_SQL_4c1d"

UCI_A = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/1000/502/Ethernet:IP:TCP"
UCI_B = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/1001/502/Ethernet:IP:TCP"
UCI_WILDCARD = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/*/502/Ethernet:IP:TCP"
MAC = "02:00:00:00:00:09"
KNOWN_HASH = "1513662987"
UNKNOWN_HASH = "999"
HASH_TO_PROTOCOL = {KNOWN_HASH: "Ethernet:ARP"}

GROUP_UUID = uuid.UUID(int=7)
START = datetime(2026, 1, 1, 1, 2, 3, tzinfo=UTC)
END = datetime(2026, 1, 1, 4, 5, 6, tzinfo=UTC)

OP_KEY = "synthetic-operator-key"
VIEW_KEY = "synthetic-viewer-key"
ROLE_KEYS = f"ops:operator:{OP_KEY},watcher:viewer:{VIEW_KEY}"


def _row(primary_type: Any = "Bound", **over: Any) -> dict[str, Any]:
    """Raw repository row: UUID id, aware datetimes, wildcard-expandable conn UCIs, MAC and numeric hashes."""
    row: dict[str, Any] = {
        "id": GROUP_UUID,
        "module": "multi",
        "start_timestamp": START,
        "end_timestamp": END,
        "primary_type": primary_type,
        "multi_type": isinstance(primary_type, list),
        "confirmed": False,
        "is_active": True,
        "series_ids": [UCI_A, UCI_B, MAC, KNOWN_HASH, UNKNOWN_HASH],
        "anomaly_type_stats": {
            "BoundViolation": {"interval_count": 1, "count": 2, "confidence_mean": 0.5, "score_norm": 0.25},
        },
        "enrichment": None,
    }
    row.update(over)
    return row


def _resolver() -> MagicMock:
    resolver = MagicMock()
    resolver.resolve_many.side_effect = lambda hashes: [HASH_TO_PROTOCOL.get(h) for h in hashes]
    return resolver


def _repo(row: dict[str, Any] | None, *, listed: bool = False) -> MagicMock:
    """Deterministic repository double; rows are deep-copied because the serializer mutates them."""
    repo = MagicMock(spec=PostgresRepository)
    repo.get_anomaly_group_by_id.side_effect = lambda _id: copy.deepcopy(row)
    if listed:
        repo.count_anomaly_groups.return_value = 1
        repo.query_anomaly_groups.return_value = [copy.deepcopy(row)] if row is not None else []
    return repo


def _service(repo: MagicMock, *, resolver: MagicMock | None = None) -> AnomalyService:
    return AnomalyService(repo, Settings(admin_api_key="synthetic-not-a-secret"), proto_resolver=resolver)


@pytest.fixture()
def override() -> Iterator[Any]:
    """Install a service through ``dependency_overrides`` and restore the previous override."""
    previous = app.dependency_overrides.get(get_anomaly_service)

    def install(service: Any) -> None:
        app.dependency_overrides[get_anomaly_service] = lambda: service

    try:
        yield install
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_anomaly_service, None)
        else:
            app.dependency_overrides[get_anomaly_service] = previous


def _settings(*, admin_key: str = "", allowed: str = "") -> Settings:
    settings = Settings(admin_api_key=admin_key)
    settings.otalon_api_allowed_keys = allowed
    return settings


# ------------------------------------------------------------ service projection


@pytest.mark.unit
@pytest.mark.parametrize("primary_type", ["Bound", ["Bound", "Absence"]])
async def test_single_projection_equals_list_projection_complete(primary_type: Any) -> None:
    row = _row(primary_type)
    list_service = _service(_repo(row, listed=True), resolver=_resolver())
    single_repo = _repo(row)
    single_service = _service(single_repo, resolver=_resolver())

    listed = (await list_service.get_anomaly_groups())["data"]
    single = await single_service.get_anomaly_group_by_id(str(GROUP_UUID))

    # complete projection, every key and value, not a spot check
    assert listed == [single]
    assert set(single) == set(listed[0])
    assert AnomalyGroupItem(**single).model_dump() == AnomalyGroupItem(**listed[0]).model_dump()

    # the serializer facts, asserted independently of the list path
    assert single["id"] == str(GROUP_UUID) and isinstance(single["id"], str)
    for key, original in (("start_timestamp", START), ("end_timestamp", END)):
        assert isinstance(single[key], str)
        parsed = datetime.fromisoformat(single[key])
        assert parsed.utcoffset() is not None and parsed == original
    assert single["primary_type"] == primary_type
    expanded = [UCI_A, UCI_B, UCI_WILDCARD, MAC, KNOWN_HASH, UNKNOWN_HASH]
    assert sorted(single["series_ids"]) == sorted(expanded)
    assert single["series_ids"] == _expand_series_ids_with_wildcards([UCI_A, UCI_B, MAC, KNOWN_HASH, UNKNOWN_HASH])
    assert UCI_WILDCARD in single["series_ids"]
    # protocols are index-parallel with the EXPANDED series_ids: numeric hashes resolve, everything else is null
    assert len(single["protocols"]) == len(single["series_ids"])
    by_series = dict(zip(single["series_ids"], single["protocols"], strict=True))
    assert by_series[KNOWN_HASH] == "Ethernet:ARP"
    assert by_series[UNKNOWN_HASH] is None
    assert by_series[MAC] is None and by_series[UCI_A] is None and by_series[UCI_WILDCARD] is None
    assert None in single["protocols"] and "Ethernet:ARP" in single["protocols"]


@pytest.mark.unit
async def test_single_projection_without_resolver_matches_list_and_has_no_protocols() -> None:
    row = _row()
    listed = (await _service(_repo(row, listed=True)).get_anomaly_groups())["data"]
    single = await _service(_repo(row)).get_anomaly_group_by_id(str(GROUP_UUID))
    assert listed == [single]
    assert "protocols" not in single


@pytest.mark.unit
async def test_single_read_makes_exactly_one_exact_read_and_no_list_or_count() -> None:
    repo = _repo(_row())
    resolver = _resolver()
    await _service(repo, resolver=resolver).get_anomaly_group_by_id(str(GROUP_UUID))
    assert repo.method_calls == [call.get_anomaly_group_by_id(str(GROUP_UUID))]
    repo.query_anomaly_groups.assert_not_called()
    repo.count_anomaly_groups.assert_not_called()
    resolver.resolve_many.assert_called_once_with([KNOWN_HASH, UNKNOWN_HASH])


@pytest.mark.unit
@pytest.mark.parametrize(
    "group_id",
    [
        "plain-id",
        "with space and 'single' \"double\" quotes",
        "x'; DROP TABLE alarm_groups; --",
        "a/b%25c+d;e?f#g\\h",
        "unicode-é-☃",
        " leading-and-trailing ",
        "0" * 512,
    ],
)
async def test_odd_and_quoted_ids_are_forwarded_verbatim(group_id: str) -> None:
    repo = _repo(_row())
    await _service(repo).get_anomaly_group_by_id(group_id)
    assert repo.method_calls == [call.get_anomaly_group_by_id(group_id)]
    args, kwargs = repo.get_anomaly_group_by_id.call_args
    assert args == (group_id,) and kwargs == {}
    assert args[0] is group_id or args[0] == group_id


@pytest.mark.unit
async def test_missing_group_raises_value_error_without_list_or_count() -> None:
    repo = _repo(None)
    with pytest.raises(ValueError, match="Alarm group not found"):
        await _service(repo, resolver=_resolver()).get_anomaly_group_by_id("absent")
    assert repo.method_calls == [call.get_anomaly_group_by_id("absent")]


@pytest.mark.unit
async def test_single_read_does_not_mutate_the_repository_row() -> None:
    row = _row()
    repo = MagicMock(spec=PostgresRepository)
    repo.get_anomaly_group_by_id.return_value = row
    before = copy.deepcopy(row)
    await _service(repo, resolver=_resolver()).get_anomaly_group_by_id(str(GROUP_UUID))
    assert row == before


# ------------------------------------------------------------------------ route


@pytest.mark.unit
def test_route_returns_direct_item_identical_to_list_item(api_client: TestClient, override: Any) -> None:
    row = _row(["Bound", "Absence"])
    override(_service(_repo(row, listed=True), resolver=_resolver()))
    listed = api_client.get(GROUPS)
    assert listed.status_code == 200
    item = listed.json()["data"][0]

    single_repo = _repo(row)
    override(_service(single_repo, resolver=_resolver()))
    single = api_client.get(f"{GROUPS}/{GROUP_UUID}")
    assert single.status_code == 200
    body = single.json()

    # direct AnomalyGroupItem, not an envelope
    assert "data" not in body and "row_count" not in body and "parameters" not in body
    assert body == item
    assert body == AnomalyGroupItem(**item).model_dump(mode="json")
    assert body["id"] == str(GROUP_UUID)
    assert body["protocols"] is not None and None in body["protocols"] and "Ethernet:ARP" in body["protocols"]
    assert single_repo.method_calls == [call.get_anomaly_group_by_id(str(GROUP_UUID))]


@pytest.mark.unit
@pytest.mark.parametrize(
    "group_id",
    [
        "with space and 'single' \"double\" quotes",
        "x'; DROP TABLE alarm_groups; --",
        "pct%25-plus+semi;colon",
        "unicode-é-☃",
    ],
)
async def test_route_forwards_percent_decoded_odd_id_exactly_once(override: Any, group_id: str) -> None:
    repo = _repo(_row())
    override(_service(repo))
    # TestClient double-decodes percent sequences; ASGITransport preserves the
    # actual once-decoded request path, as verified against the same producer.
    with patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://fixture.invalid",
            headers={"X-API-Key": VIEW_KEY},
        ) as client:
            response = await client.get(f"{GROUPS}/{quote(group_id, safe='')}")
    assert response.status_code == 200
    assert repo.method_calls == [call.get_anomaly_group_by_id(group_id)]


@pytest.mark.unit
def test_route_missing_group_is_404_without_list_or_count(api_client: TestClient, override: Any) -> None:
    repo = _repo(None)
    override(_service(repo))
    response = api_client.get(f"{GROUPS}/absent-id")
    assert response.status_code == 404
    body = response.json()
    assert isinstance(body["detail"], str) and "not found" in body["detail"].lower()
    assert "id" not in body and "series_ids" not in body
    assert repo.method_calls == [call.get_anomaly_group_by_id("absent-id")]


@pytest.mark.unit
@pytest.mark.parametrize("error", [RuntimeError, OSError, KeyError, TypeError])
def test_route_producer_failure_is_sanitized_500(api_client: TestClient, override: Any, error: type[Exception]) -> None:
    repo = MagicMock(spec=PostgresRepository)
    repo.get_anomaly_group_by_id.side_effect = error(f"SELECT * FROM {SENTINEL} password=hunter2")
    override(_service(repo))
    response = api_client.get(f"{GROUPS}/some-id")
    assert response.status_code == 500
    assert SENTINEL not in response.text and "hunter2" not in response.text and "SELECT" not in response.text
    body = response.json()
    assert body == {"detail": "Failed to query anomaly group"}
    repo.query_anomaly_groups.assert_not_called()
    repo.count_anomaly_groups.assert_not_called()


@pytest.mark.unit
def test_route_serializer_failure_is_sanitized_500(api_client: TestClient, override: Any) -> None:
    """A resolver failure inside the REAL serializer must not leak private text."""
    resolver = MagicMock()
    resolver.resolve_many.side_effect = RuntimeError(f"resolver {SENTINEL} password=hunter2")
    override(_service(_repo(_row()), resolver=resolver))
    response = api_client.get(f"{GROUPS}/{GROUP_UUID}")
    assert response.status_code == 500
    assert SENTINEL not in response.text and "hunter2" not in response.text
    assert response.json() == {"detail": "Failed to query anomaly group"}


# ------------------------------------------------------------------------- auth


@pytest.mark.unit
def test_route_auth_rejects_anonymous_and_wrong_credential_before_the_service(override: Any) -> None:
    repo = _repo(_row())
    override(_service(repo))
    with (
        patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)),
        patch("otalon_api.middleware.session_auth.get_session_repo") as get_repo,
    ):
        get_repo.return_value.validate_and_touch.return_value = None
        client = TestClient(app, raise_server_exceptions=False)
        anonymous = client.get(f"{GROUPS}/{GROUP_UUID}")
        wrong = client.get(f"{GROUPS}/{GROUP_UUID}", headers={"X-API-Key": "wrong"})
    assert anonymous.status_code == 401 and wrong.status_code == 401
    assert "series_ids" not in anonymous.text and "series_ids" not in wrong.text
    assert repo.method_calls == []


@pytest.mark.unit
def test_route_auth_unconfigured_registry_is_rejected_before_the_service(override: Any) -> None:
    repo = _repo(_row())
    override(_service(repo))
    with patch("otalon_api.middleware.auth.get_settings", return_value=_settings()):
        client = TestClient(app, headers={"X-API-Key": ""}, raise_server_exceptions=False)
        response = client.get(f"{GROUPS}/{GROUP_UUID}")
    assert response.status_code == 503
    assert repo.method_calls == []


@pytest.mark.unit
@pytest.mark.parametrize("key", [VIEW_KEY, OP_KEY])
async def test_route_auth_valid_keys_read_the_complete_projection(override: Any, key: str) -> None:
    row = _row()
    repo = _repo(row)
    override(_service(repo, resolver=_resolver()))
    listed = (await _service(_repo(row, listed=True), resolver=_resolver()).get_anomaly_groups())["data"][0]
    with patch("otalon_api.middleware.auth.get_settings", return_value=_settings(allowed=ROLE_KEYS)):
        client = TestClient(app, headers={"X-API-Key": key}, raise_server_exceptions=False)
        response = client.get(f"{GROUPS}/{GROUP_UUID}")
    assert response.status_code == 200
    assert key not in response.text
    assert repo.method_calls == [call.get_anomaly_group_by_id(str(GROUP_UUID))]
    assert response.json() == AnomalyGroupItem(**listed).model_dump(mode="json")


@pytest.mark.unit
@pytest.mark.parametrize("method", ["post", "put", "delete"])
def test_route_only_adds_get_read_no_mutation_reaches_the_repository(
    api_client: TestClient, override: Any, method: str
) -> None:
    repo = _repo(_row())
    override(_service(repo))
    response = getattr(api_client, method)(f"{GROUPS}/{GROUP_UUID}")
    assert response.status_code in {401, 403, 405}
    assert repo.method_calls == []
