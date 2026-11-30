"""Health check endpoint for SOC Prime backend."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from api.dependencies import get_event_store
from trace_soc.store.base import EventStore
from trace_soc.store.sqlite import SqliteEventStore

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    summary="Check service health and database status",
)
async def health_check(
    store: Annotated[EventStore, Depends(get_event_store)],
) -> dict[str, Any]:
    """Return backend health and database readiness."""
    wal_active = False
    if isinstance(store, SqliteEventStore):
        wal_active = store.verify_wal_mode()

    return {
        "status": "ok",
        "version": "0.1.0",
        "database": "connected",
        "wal_mode": wal_active,
    }
