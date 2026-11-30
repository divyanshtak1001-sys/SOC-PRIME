"""Collector event ingestion API router for SOC Prime.

Follows Section 8 and Section 4 of prompt:
Endpoint: POST /api/v1/ingest/events
- Validates batch payload
- Authenticates collector token
- Enforces rate limits and batch size limits
- Deduplicates using deterministic event_uid
- Returns structured BatchIngestResponse distinguishing accepted, duplicates, and errors
"""

import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status

from api.config import Settings, get_settings
from api.dependencies import (
    RateLimiter,
    get_event_store,
    get_ingest_rate_limiter,
    verify_collector_token,
)
from trace_soc.schema import BatchIngestRequest, BatchIngestResponse
from trace_soc.store.base import EventStore

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ingest", tags=["Ingest"])


@router.post(
    "/events",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_200_OK,
    summary="Ingest a batch of normalized Windows security events",
)
async def ingest_events(
    request: Request,
    batch: BatchIngestRequest,
    _token: Annotated[str, Depends(verify_collector_token)],
    store: Annotated[EventStore, Depends(get_event_store)],
    settings: Annotated[Settings, Depends(get_settings)],
    limiter: Annotated[RateLimiter, Depends(get_ingest_rate_limiter)],
) -> BatchIngestResponse:
    """Ingest a batch of normalized security events from a collector.

    Authenticates via collector bearer token.
    Idempotent: duplicate events (by event_uid) are detected and not duplicated.
    """
    # Enforce rate limit
    limiter.check(request)

    # Validate batch size
    event_count = len(batch.events)
    if event_count > settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Batch size {event_count} exceeds maximum allowed "
                f"limit of {settings.max_batch_size} events"
            ),
        )

    # Attach batch_id to events if not already present
    for evt in batch.events:
        if not evt.ingest_batch_id:
            object.__setattr__(evt, "ingest_batch_id", batch.batch_id)

    # Ingest batch in store transactionally with safe error handling
    try:
        accepted, duplicates = store.add_batch(batch.events)
    except Exception as exc:
        logger.error(
            "Storage failure while ingesting batch: id=%s error_type=%s",
            batch.batch_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal storage error while persisting event batch",
        ) from exc

    if accepted == event_count and duplicates == 0:
        batch_status: Literal["success", "partial", "duplicate"] = "success"
    elif accepted == 0 and duplicates > 0:
        batch_status = "duplicate"
    else:
        batch_status = "partial"

    # Structured logging with zero leakage of sensitive event fields or tokens
    logger.info(
        "Ingested batch: id=%s total=%d accepted=%d duplicates=%d status=%s",
        batch.batch_id,
        event_count,
        accepted,
        duplicates,
        batch_status,
    )

    return BatchIngestResponse(
        batch_id=batch.batch_id,
        status=batch_status,
        received=event_count,
        accepted=accepted,
        duplicates=duplicates,
        rejected=0,
        errors=[],
    )
