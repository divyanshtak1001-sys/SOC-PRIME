"""Collector heartbeat, checkpoint-reset notice, and collector health API routers."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from api.config import Settings, get_settings
from api.dependencies import (
    RateLimiter,
    get_event_store,
    get_ingest_rate_limiter,
    verify_collector_token,
)
from trace_soc.schema import (
    CheckpointResetRequest,
    CollectorHeartbeatRequest,
    CollectorNotice,
    CollectorStatusResponse,
    QuarantinedEvent,
)
from trace_soc.store.base import EventStore

logger = logging.getLogger(__name__)

# Push routes exposed to the authenticated Windows sensor listener
collector_push_router = APIRouter(prefix="/collectors", tags=["Collectors"])

# Read/monitoring routes exposed ONLY on the localhost control/UI backend
collector_read_router = APIRouter(prefix="/collectors", tags=["Collectors"])


@collector_push_router.post(
    "/heartbeat",
    response_model=CollectorStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Receive periodic heartbeat and channel lag telemetry from a collector",
)
async def post_heartbeat(
    request: Request,
    payload: CollectorHeartbeatRequest,
    _token: Annotated[str, Depends(verify_collector_token)],
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_ingest_rate_limiter)],
) -> CollectorStatusResponse:
    """Record collector heartbeat, checkpoint positions, and lag metrics."""
    limiter.check(request)
    try:
        result = store.record_heartbeat(payload)
    except Exception as exc:
        logger.error(
            "Failed to persist heartbeat: collector=%s error_type=%s",
            payload.collector_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Temporary storage error while recording heartbeat",
        ) from exc

    logger.info(
        "Collector heartbeat: id=%s host=%s status=%s total_lag=%d",
        payload.collector_id,
        payload.host,
        payload.status,
        result.total_lag_events,
    )
    return result


@collector_push_router.post(
    "/checkpoint-reset",
    response_model=CollectorNotice,
    status_code=status.HTTP_200_OK,
    summary="Record a log clear or EventRecordID checkpoint reset notice",
)
async def post_checkpoint_reset(
    request: Request,
    payload: CheckpointResetRequest,
    _token: Annotated[str, Depends(verify_collector_token)],
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_ingest_rate_limiter)],
) -> CollectorNotice:
    """Durably persist a collector checkpoint reset or log clear notice (e.g. 1102/104)."""
    limiter.check(request)
    try:
        notice = store.record_checkpoint_reset(payload)
    except Exception as exc:
        logger.error(
            "Failed to persist checkpoint-reset: collector=%s channel=%s error_type=%s",
            payload.collector_id,
            payload.channel,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Temporary storage error while recording checkpoint reset",
        ) from exc

    logger.warning(
        "Collector checkpoint reset recorded: collector=%s channel=%s reason=%s prev=%s observed=%s",
        payload.collector_id,
        payload.channel,
        payload.reason,
        payload.previous_checkpoint,
        payload.observed_record_id,
    )
    return notice


@collector_read_router.get(
    "",
    response_model=list[CollectorStatusResponse],
    status_code=status.HTTP_200_OK,
    summary="List registered collectors with last-seen, lag, and recent notices",
)
async def get_collectors(
    store: Annotated[EventStore, Depends(get_event_store)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> list[CollectorStatusResponse]:
    """Return collector health and lag status for monitoring."""
    return store.list_collectors(
        offline_threshold_seconds=settings.collector_offline_threshold_seconds
    )


@collector_read_router.get(
    "/quarantined",
    response_model=list[QuarantinedEvent],
    status_code=status.HTTP_200_OK,
    summary="List quarantined raw collector records for analyst inspection",
)
async def get_quarantined_events(
    store: Annotated[EventStore, Depends(get_event_store)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[QuarantinedEvent]:
    """Return recent quarantined raw payloads without executing or rendering HTML."""
    return store.list_quarantined(limit=limit)
