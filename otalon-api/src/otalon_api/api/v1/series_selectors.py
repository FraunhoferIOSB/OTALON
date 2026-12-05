"""Selector routes: page, exact detail and selected-key alarm evidence page.

Read-only GET routes. Parameters are query parameters validated by the existing
Pydantic request models (cross-field errors surface as 422 before any service
call). Synchronous services run in a worker thread.
"""

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from loguru import logger

from otalon_api.api.schemas.timeseries import (
    SelectorAlarmPageRequest,
    SelectorAlarmPageResponse,
    SelectorDetailRequest,
    SelectorDetailResponse,
    SelectorPageRequest,
    SelectorPageResponse,
)
from otalon_api.dependencies import get_selector_service
from otalon_api.services.selector_service import SelectorAlarmGroupNotFound, SelectorService

router = APIRouter(prefix="/api/v1/timeseries/selectors", tags=["timeseries"])

_FAILURE_DETAIL = "Selector request failed"


async def _run(operation: str, call: Any, request: Any) -> Any:
    """Run one synchronous service call in a thread with sanitized failure mapping."""
    try:
        return await asyncio.to_thread(call, request)
    except SelectorAlarmGroupNotFound as exc:
        raise HTTPException(status_code=404, detail="Alarm group not found") from exc
    except Exception as exc:
        # Log only the exception type; the payload may carry SQL or identifiers.
        logger.error("selector {} failed: {}", operation, type(exc).__name__)
        raise HTTPException(status_code=500, detail=_FAILURE_DETAIL) from None


@router.get("/page", response_model=SelectorPageResponse)
async def selector_page(
    request: Annotated[SelectorPageRequest, Query()],
    http_request: Request,
    service: SelectorService = Depends(get_selector_service),
) -> SelectorPageResponse:
    """Return one globally filtered selector page."""
    # FastAPI includes default-factory query values in model_fields_set. Preserve
    # omitted scope versus an explicitly loaded scope from the actual HTTP query.
    if "alarm_group_ids" not in http_request.query_params:
        request.model_fields_set.discard("alarm_group_ids")
    return await _run("page", service.page, request)


@router.get("/detail", response_model=SelectorDetailResponse)
async def selector_detail(
    request: Annotated[SelectorDetailRequest, Query()],
    service: SelectorService = Depends(get_selector_service),
) -> SelectorDetailResponse:
    """Return the exact selected-key detail."""
    result = await _run("detail", service.detail, request)
    if result is None:
        raise HTTPException(status_code=404, detail="Selector key not found")
    return result


@router.get("/alarm-page", response_model=SelectorAlarmPageResponse)
async def selector_alarm_page(
    request: Annotated[SelectorAlarmPageRequest, Query()],
    http_request: Request,
    service: SelectorService = Depends(get_selector_service),
) -> SelectorAlarmPageResponse:
    """Return the selected-key alarm evidence page."""
    # Same presence rule as the page route: default-factory values appear in
    # model_fields_set, so use the actual HTTP query to tell omitted from explicit.
    if "alarm_group_ids" not in http_request.query_params:
        request.model_fields_set.discard("alarm_group_ids")
    result = await _run("alarm_page", service.alarm_page, request)
    if result is None:
        raise HTTPException(status_code=404, detail="Selector key not found")
    return result
