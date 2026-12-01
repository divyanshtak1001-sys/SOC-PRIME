"""Scoped collector-only FastAPI ASGI application.

Designed to bind ONLY to the isolated VirtualBox host-only adapter IP (e.g. 192.168.56.1:8001)
behind a scoped ufw firewall rule. Never exposes read APIs, UI routes, cases, or events.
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
        description="Authenticated collector-only listener for the isolated lab VM",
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
