"""Control-plane read and live-streaming API router for stored Windows events.

Mounted ONLY on the localhost control-plane app (api.main:app), never on the
VM-facing collector listener (api.collector_app:collector_app).
All persistence queries go strictly through the EventStore interface.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse

from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from trace_soc.detect.engine import DetectionFinding, applicable_rule_ids, detect, rule_inventory
from trace_soc.detect.enrichment import to_compact_event
from trace_soc.schema import (
    CompactEventSearchResponse,
    EventFilter,
    EventSearchResponse,
    EventSummaryResponse,
    NormalizedEvent,
)
from trace_soc.store.base import EventStore
from trace_soc.timeutil import now_utc, parse_iso_utc

router = APIRouter(tags=["Events"])


def _parse_optional_utc(value: str | None, field_name: str) -> datetime | None:
    if value is None or not value.strip():
        return None
    try:
        return parse_iso_utc(value)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid UTC timestamp for '{field_name}': timezone required ({exc})",
        ) from exc


@router.get(
    "/events/summary",
    response_model=EventSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Return real aggregated counts and distributions across stored events",
)
async def get_events_summary(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    recent_minutes: Annotated[int, Query(ge=1, le=1440)] = 15,
) -> EventSummaryResponse:
    """Compute real event volume and channel/host metrics behind EventStore."""
    limiter.check(request)
    return store.get_event_summary(recent_minutes=recent_minutes)


@router.get(
    "/detections",
    response_model=list[DetectionFinding],
    status_code=status.HTTP_200_OK,
    summary="Evaluate checked-in Sigma rules and correlations against stored events",
)
async def get_detections(
    request: Request,
    response: Response,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=1440)] = 60,
    limit: Annotated[int, Query(ge=1, le=500)] = 500,
) -> list[DetectionFinding]:
    """Compute findings from genuine normalized events without mutating evidence."""
    limiter.check(request)
    now = datetime.now(UTC)
    evaluation_start = now - timedelta(minutes=window_minutes)
    filters = EventFilter(start_time=evaluation_start, end_time=now)
    eligible = store.count(filters)
    iterator = getattr(store, "iter_search", None)
    if iterator is not None:
        events = list(iterator(filters, batch_size=500, max_events=50_000))
    else:
        events = list(store.iter_time_range(evaluation_start, now, batch_size=500))
    findings = detect(events)
    response.headers["X-Events-Eligible"] = str(eligible)
    response.headers["X-Events-Evaluated"] = str(len(events))
    response.headers["X-Evaluation-Truncated"] = "true" if eligible > len(events) else "false"
    response.headers["X-Rules-Executed"] = str(len(rule_inventory()))
    response.headers["X-Applicable-Rules"] = str(len(applicable_rule_ids(events)))
    response.headers["X-Findings-Total"] = str(len(findings))
    return findings[:limit]


def _parse_int_list(raw: str | None) -> list[int] | None:
    if not raw or not raw.strip():
        return None
    items: list[int] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned:
            try:
                val = int(cleaned)
                if val >= 0:
                    items.append(val)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid integer in event_ids: '{cleaned}'",
                ) from exc
    return items or None


def _parse_str_list(raw: str | None) -> list[str] | None:
    if not raw or not raw.strip():
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _build_event_filter(
    *,
    host: str | None = None,
    host_contains: str | None = None,
    channel: str | None = None,
    channels: str | None = None,
    provider: str | None = None,
    event_id: int | None = None,
    event_ids: str | None = None,
    sid: str | None = None,
    user: str | None = None,
    source: str | None = None,
    sources: str | None = None,
    process: str | None = None,
    ip: str | None = None,
    domain: str | None = None,
    file_hash: str | None = None,
    search: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
) -> EventFilter:
    return EventFilter(
        host=host.strip() if host and host.strip() else None,
        host_contains=host_contains.strip() if host_contains and host_contains.strip() else None,
        channel=channel.strip() if channel and channel.strip() else None,
        channels=_parse_str_list(channels),
        provider=provider.strip() if provider and provider.strip() else None,
        event_id=event_id,
        event_ids=_parse_int_list(event_ids),
        sid=sid.strip() if sid and sid.strip() else None,
        user=user.strip() if user and user.strip() else None,
        source=source.strip() if source and source.strip() else None,
        sources=_parse_str_list(sources),
        process=process.strip() if process and process.strip() else None,
        ip=ip.strip() if ip and ip.strip() else None,
        domain=domain.strip() if domain and domain.strip() else None,
        file_hash=file_hash.strip() if file_hash and file_hash.strip() else None,
        search=search.strip() if search and search.strip() else None,
        start_time=_parse_optional_utc(start_time, "start_time"),
        end_time=_parse_optional_utc(end_time, "end_time"),
    )


@router.get(
    "/events",
    response_model=EventSearchResponse,
    status_code=status.HTTP_200_OK,
    summary="Search stored normalized events with filters and cursor pagination",
)
async def list_events(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    host: Annotated[str | None, Query(max_length=128)] = None,
    host_contains: Annotated[str | None, Query(max_length=128)] = None,
    channel: Annotated[str | None, Query(max_length=128)] = None,
    channels: Annotated[str | None, Query(max_length=512)] = None,
    provider: Annotated[str | None, Query(max_length=128)] = None,
    event_id: Annotated[int | None, Query(ge=0)] = None,
    event_ids: Annotated[str | None, Query(max_length=256)] = None,
    sid: Annotated[str | None, Query(max_length=128)] = None,
    user: Annotated[str | None, Query(max_length=128)] = None,
    source: Annotated[str | None, Query(max_length=32)] = None,
    sources: Annotated[str | None, Query(max_length=128)] = None,
    process: Annotated[str | None, Query(max_length=128)] = None,
    ip: Annotated[str | None, Query(max_length=64)] = None,
    domain: Annotated[str | None, Query(max_length=256)] = None,
    file_hash: Annotated[str | None, Query(max_length=128)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    cursor: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> EventSearchResponse:
    """Query normalized events through EventStore with deterministic cursor pagination."""
    limiter.check(request)

    filters = _build_event_filter(
        host=host,
        host_contains=host_contains,
        channel=channel,
        channels=channels,
        provider=provider,
        event_id=event_id,
        event_ids=event_ids,
        sid=sid,
        user=user,
        source=source,
        sources=sources,
        process=process,
        ip=ip,
        domain=domain,
        file_hash=file_hash,
        search=search,
        start_time=start_time,
        end_time=end_time,
    )

    try:
        events, next_cursor = store.search(filters=filters, cursor=cursor, limit=limit)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    total_matching = store.count(filters=filters)
    return EventSearchResponse(
        events=events,
        next_cursor=next_cursor,
        total_matching=total_matching,
    )


@router.get(
    "/events/compact",
    response_model=CompactEventSearchResponse,
    status_code=status.HTTP_200_OK,
    summary="Search stored events using lightweight rows (omitting raw XML) for fast collapsed streams",
)
async def list_events_compact(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    host: Annotated[str | None, Query(max_length=128)] = None,
    host_contains: Annotated[str | None, Query(max_length=128)] = None,
    channel: Annotated[str | None, Query(max_length=128)] = None,
    channels: Annotated[str | None, Query(max_length=512)] = None,
    provider: Annotated[str | None, Query(max_length=128)] = None,
    event_id: Annotated[int | None, Query(ge=0)] = None,
    event_ids: Annotated[str | None, Query(max_length=256)] = None,
    sid: Annotated[str | None, Query(max_length=128)] = None,
    user: Annotated[str | None, Query(max_length=128)] = None,
    source: Annotated[str | None, Query(max_length=32)] = None,
    sources: Annotated[str | None, Query(max_length=128)] = None,
    process: Annotated[str | None, Query(max_length=128)] = None,
    ip: Annotated[str | None, Query(max_length=64)] = None,
    domain: Annotated[str | None, Query(max_length=256)] = None,
    file_hash: Annotated[str | None, Query(max_length=128)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    cursor: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> CompactEventSearchResponse:
    """Return lightweight event rows with entity previews and accurate total counts."""
    limiter.check(request)
    filters = _build_event_filter(
        host=host,
        host_contains=host_contains,
        channel=channel,
        channels=channels,
        provider=provider,
        event_id=event_id,
        event_ids=event_ids,
        sid=sid,
        user=user,
        source=source,
        sources=sources,
        process=process,
        ip=ip,
        domain=domain,
        file_hash=file_hash,
        search=search,
        start_time=start_time,
        end_time=end_time,
    )
    try:
        events, next_cursor = store.search(filters=filters, cursor=cursor, limit=limit)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    total_matching = store.count(filters=filters)
    total_stored = store.count()
    return CompactEventSearchResponse(
        events=[to_compact_event(ev) for ev in events],
        next_cursor=next_cursor,
        total_matching=total_matching,
        total_stored=total_stored,
    )


@router.get(
    "/events/{event_uid}",
    response_model=NormalizedEvent,
    status_code=status.HTTP_200_OK,
    summary="Fetch a single normalized event with canonical data and raw XML evidence",
)
async def get_event_by_uid(
    request: Request,
    event_uid: str,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> NormalizedEvent:
    """Return full event details and original raw evidence by deterministic event_uid."""
    limiter.check(request)
    event = store.get(event_uid)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event '{event_uid}' not found",
        )
    return event


@router.get(
    "/stream",
    summary="Server-Sent Events stream of newly ingested Windows events",
)
async def stream_events(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    after_id: Annotated[int | None, Query(ge=0)] = None,
    since: Annotated[str | None, Query(max_length=64)] = None,
    max_events: Annotated[int | None, Query(ge=1, le=500)] = None,
) -> StreamingResponse:
    """Stream newly stored events using Server-Sent Events (resumable via Last-Event-ID)."""
    limiter.check(request)

    cursor_id = 0
    has_explicit_cursor = False
    if after_id is not None:
        cursor_id = after_id
        has_explicit_cursor = True
    elif last_event_id is not None and last_event_id.strip():
        try:
            cursor_id = max(0, int(last_event_id.strip()))
            has_explicit_cursor = True
        except ValueError:
            cursor_id = 0

    since_dt = _parse_optional_utc(since, "since")
    if not has_explicit_cursor and since_dt is None:
        # Default stream starts from connection time unless caller specified after_id/Last-Event-ID/since
        since_dt = now_utc()

    async def event_generator() -> AsyncIterator[str]:
        nonlocal cursor_id
        emitted = 0
        idle_ticks = 0

        # Emit initial connected comment so browser EventSource fires onopen immediately
        yield ": connected\n\n"

        while True:
            if await request.is_disconnected():
                break

            batch = store.iter_ingested_after(
                since_utc=since_dt if cursor_id == 0 else None,
                after_id=cursor_id,
                limit=50,
            )

            if batch:
                idle_ticks = 0
                for row_id, evt in batch:
                    cursor_id = row_id
                    payload = json.dumps(evt.model_dump(mode="json"))
                    yield f"id: {row_id}\nevent: event\ndata: {payload}\n\n"
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return
            else:
                idle_ticks += 1
                if idle_ticks >= 15:
                    idle_ticks = 0
                    yield ": ping\n\n"

            await asyncio.sleep(1.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
