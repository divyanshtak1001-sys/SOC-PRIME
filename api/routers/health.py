"""Health and readiness check endpoints for SOC Prime backend."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response, status

from api.config import Settings, get_settings
from api.dependencies import get_event_store
from trace_soc.store.base import EventStore
from trace_soc.store.sqlite import SqliteEventStore

router = APIRouter(tags=["Health"])


def _collect_route_paths(app_obj: Any) -> set[str]:
    """Extract mounted route paths across FastAPI direct and included routers."""
    paths: set[str] = set()
    for route in getattr(app_obj, "routes", []):
        direct_path = getattr(route, "path", None)
        if isinstance(direct_path, str):
            paths.add(direct_path)
        orig = getattr(route, "original_router", None)
        inc = getattr(route, "include_context", None)
        if orig is not None:
            prefix = getattr(inc, "prefix", "") if inc else ""
            for sub in getattr(orig, "routes", []):
                sub_path = getattr(sub, "path", "")
                if isinstance(sub_path, str):
                    paths.add(f"{prefix}{sub_path}")
    return paths


def _build_health_payload(
    request: Request,
    store: EventStore,
    settings: Settings,
) -> tuple[bool, dict[str, Any]]:
    """Collect real non-secret service, DB, migration, auth, and route readiness."""
    wal_active = False
    db_connected = False
    migration_version: str | None = None

    try:
        if isinstance(store, SqliteEventStore):
            wal_active = store.verify_wal_mode()
            migration_version = store.get_migration_version()
            db_connected = True
        else:
            store.count()
            db_connected = True
    except Exception:
        db_connected = False

    auth_configured = bool(settings.collector_token.get_secret_value().strip())
    route_paths = _collect_route_paths(request.app)
    ingest_available = (
        "/api/v1/ingest/raw-xml" in route_paths or "/api/v1/ingest/events" in route_paths
    )
    sse_available = "/api/v1/stream" in route_paths
    ready = db_connected and auth_configured

    payload: dict[str, Any] = {
        "status": "ok" if db_connected else "degraded",
        "ready": ready,
        "version": "0.1.0",
        "database": "connected" if db_connected else "error",
        "wal_mode": wal_active,
        "migration_version": migration_version,
        "collector_auth_configured": auth_configured,
        "ingest_available": ingest_available,
        "sse_available": sse_available,
    }
    return ready, payload


@router.get(
    "/health",
    summary="Check service health and database status",
)
async def health_check(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return backend health and database readiness."""
    _ready, payload = _build_health_payload(request, store, settings)
    return payload


@router.get(
    "/ready",
    summary="Verify strict readiness (database, migrations, auth, ingestion, SSE)",
)
async def readiness_check(
    request: Request,
    response: Response,
    store: Annotated[EventStore, Depends(get_event_store)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return 200 only when database and collector authentication are ready."""
    ready, payload = _build_health_payload(request, store, settings)
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return payload
