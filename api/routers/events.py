"""Control-plane read and live-streaming API router for stored Windows events.

Mounted ONLY on the localhost control-plane app (api.main:app), never on the
VM-facing collector listener (api.collector_app:collector_app).
All persistence queries go strictly through the EventStore interface.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from trace_soc.schema import (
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
    channel: Annotated[str | None, Query(max_length=128)] = None,
    event_id: Annotated[int | None, Query(ge=0)] = None,
    sid: Annotated[str | None, Query(max_length=128)] = None,
    source: Annotated[str | None, Query(max_length=32)] = None,
    process: Annotated[str | None, Query(max_length=128)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    cursor: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> EventSearchResponse:
    """Query normalized events through EventStore with deterministic cursor pagination."""
    limiter.check(request)

    filters = EventFilter(
        host=host.strip() if host else None,
        channel=channel.strip() if channel else None,
        event_id=event_id,
        sid=sid.strip() if sid else None,
        source=source.strip() if source else None,
        process=process.strip() if process else None,
        search=search.strip() if search else None,
        start_time=_parse_optional_utc(start_time, "start_time"),
        end_time=_parse_optional_utc(end_time, "end_time"),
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
