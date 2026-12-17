"""Collector event ingestion API router for SOC Prime.

Supports:
- POST /api/v1/ingest/events: Normalized event JSON batches (mode compatibility & upload internal)
- POST /api/v1/ingest/raw-xml: Versioned raw Windows Event XML batches from PowerShell collector
  with per-event durable outcomes (accepted, duplicate, quarantined) and atomic transactions.
"""

import hashlib
import logging
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status

from api.config import Settings, get_settings
from api.dependencies import (
    RateLimiter,
    get_event_store,
    get_ingest_rate_limiter,
    verify_collector_token,
)
from api.routers.security_ops import process_ingested_events
from trace_soc.normalize import NormalizationError, normalize_evtx_xml
from trace_soc.schema import (
    BatchIngestRequest,
    BatchIngestResponse,
    NormalizedEvent,
    QuarantinedEvent,
    RawXmlBatchRequest,
    RawXmlBatchResponse,
    RawXmlEventResult,
)
from trace_soc.store.base import EventStore
from trace_soc.uid import calculate_raw_sha256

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
    background_tasks: BackgroundTasks,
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
    if accepted:
        background_tasks.add_task(process_ingested_events, store)

    return BatchIngestResponse(
        batch_id=batch.batch_id,
        status=batch_status,
        received=event_count,
        accepted=accepted,
        duplicates=duplicates,
        rejected=0,
        errors=[],
    )


def _quarantine_uid(collector_id: str, channel: str, record_id: int, raw_sha256: str) -> str:
    """Compute deterministic quarantine UID for idempotent quarantine storage."""
    key = f"{collector_id}|{channel.strip().lower()}|{record_id}|{raw_sha256}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return f"quar-{digest[:32]}"


@router.post(
    "/raw-xml",
    response_model=RawXmlBatchResponse,
    status_code=status.HTTP_200_OK,
    summary="Ingest raw Windows Event XML envelopes from the Windows sensor",
)
async def ingest_raw_xml(
    request: Request,
    background_tasks: BackgroundTasks,
    batch: RawXmlBatchRequest,
    _token: Annotated[str, Depends(verify_collector_token)],
    store: Annotated[EventStore, Depends(get_event_store)],
    settings: Annotated[Settings, Depends(get_settings)],
    limiter: Annotated[RateLimiter, Depends(get_ingest_rate_limiter)],
) -> RawXmlBatchResponse:
    """Normalize, verify, and durably persist/quarantine a batch of raw Windows XML events.

    - Top-level structural errors return 422 / 400.
    - Transient storage errors return retryable 503 without acknowledging the batch.
    - Every event in a 200 response has a durable terminal outcome: accepted, duplicate, or quarantined.
    """
    limiter.check(request)

    event_count = len(batch.events)
    if event_count > settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Batch size {event_count} exceeds maximum allowed "
                f"limit of {settings.max_batch_size} events"
            ),
        )

    valid_events: list[NormalizedEvent] = []
    quarantined_events: list[QuarantinedEvent] = []
    # Track per-index state before durable storage commit
    pending_map: list[
        tuple[int, str, int, NormalizedEvent | None, QuarantinedEvent | None, str | None]
    ] = []

    for idx, env in enumerate(batch.events):
        try:
            normalized = normalize_evtx_xml(
                raw_xml=env.raw_xml,
                source="collector",
                expected_channel=env.channel,
                expected_record_id=env.record_id,
                ingest_batch_id=batch.batch_id,
            )
            valid_events.append(normalized)
            pending_map.append((idx, env.channel, env.record_id, normalized, None, None))
        except NormalizationError as exc:
            raw_hash = calculate_raw_sha256(env.raw_xml)
            q_uid = _quarantine_uid(batch.collector_id, env.channel, env.record_id, raw_hash)
            q_rec = QuarantinedEvent(
                quarantine_uid=q_uid,
                batch_id=batch.batch_id,
                collector_id=batch.collector_id,
                channel_hint=env.channel,
                record_id_hint=env.record_id,
                raw_payload=env.raw_xml,
                raw_sha256=raw_hash,
                error_code=exc.error_code,
                error_detail=str(exc),
            )
            quarantined_events.append(q_rec)
            pending_map.append((idx, env.channel, env.record_id, None, q_rec, str(exc)))

    # Persist valid and quarantined records in a single atomic transaction
    try:
        accepted_uids, _duplicate_uids = store.add_mixed_batch(valid_events, quarantined_events)
    except Exception as exc:
        logger.error(
            "Transient storage error during raw-xml batch: id=%s collector=%s error_type=%s",
            batch.batch_id,
            batch.collector_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Temporary storage error; retry batch without advancing checkpoint",
            headers={"Retry-After": "5"},
        ) from exc

    results: list[RawXmlEventResult] = []
    accepted_count = 0
    duplicate_count = 0
    quarantined_count = 0
    seen_in_batch: set[str] = set()

    for idx, ch, rec_id, norm, q_item, err_msg in pending_map:
        if norm is not None:
            if norm.event_uid in accepted_uids and norm.event_uid not in seen_in_batch:
                seen_in_batch.add(norm.event_uid)
                accepted_count += 1
                results.append(
                    RawXmlEventResult(
                        index=idx,
                        channel=ch,
                        record_id=rec_id,
                        outcome="accepted",
                        event_uid=norm.event_uid,
                    )
                )
            else:
                duplicate_count += 1
                results.append(
                    RawXmlEventResult(
                        index=idx,
                        channel=ch,
                        record_id=rec_id,
                        outcome="duplicate",
                        event_uid=norm.event_uid,
                    )
                )
        elif q_item is not None:
            quarantined_count += 1
            results.append(
                RawXmlEventResult(
                    index=idx,
                    channel=ch,
                    record_id=rec_id,
                    outcome="quarantined",
                    quarantine_uid=q_item.quarantine_uid,
                    error=err_msg,
                )
            )

    batch_status: Literal["success", "partial", "duplicate", "quarantined"]
    if accepted_count == event_count:
        batch_status = "success"
    elif duplicate_count == event_count:
        batch_status = "duplicate"
    elif quarantined_count == event_count:
        batch_status = "quarantined"
    else:
        batch_status = "partial"

    logger.info(
        "Raw XML batch stored: id=%s collector=%s received=%d accepted=%d dup=%d quar=%d status=%s",
        batch.batch_id,
        batch.collector_id,
        event_count,
        accepted_count,
        duplicate_count,
        quarantined_count,
        batch_status,
    )
    if accepted_uids:
        background_tasks.add_task(process_ingested_events, store)

    return RawXmlBatchResponse(
        batch_id=batch.batch_id,
        status=batch_status,
        acknowledged=True,
        received=event_count,
        accepted=accepted_count,
        duplicates=duplicate_count,
        quarantined=quarantined_count,
        results=results,
    )
