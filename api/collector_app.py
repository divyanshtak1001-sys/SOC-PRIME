"""Loopback-scoped collector-only FastAPI ASGI application.

The native Windows deployment binds this listener to 127.0.0.1 and exposes only health,
authenticated ingestion, and collector push routes. It never exposes UI or read APIs.
"""

from fastapi import FastAPI

from api.main import RequestSizeLimitMiddleware, lifespan
from api.routers.collectors import collector_push_router
from api.routers.health import router as health_router
from api.routers.ingest import router as ingest_router


def create_collector_app() -> FastAPI:
    """Create the minimal scoped ASGI app exposing only collector ingestion and heartbeat routes."""
    c_app = FastAPI(
        title="SOC Prime Scoped Collector Listener",
        version="0.1.0",
        description="Authenticated collector-only listener for the native Windows sensor",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    c_app.add_middleware(RequestSizeLimitMiddleware)
    c_app.include_router(health_router, prefix="/api/v1")
    c_app.include_router(ingest_router, prefix="/api/v1")
    c_app.include_router(collector_push_router, prefix="/api/v1")
    return c_app


collector_app = create_collector_app()
