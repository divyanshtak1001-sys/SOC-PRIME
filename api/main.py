"""FastAPI application entrypoint for SOC Prime."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from api.config import get_settings
from api.routers.assistant import router as assistant_router
from api.routers.collectors import collector_push_router, collector_read_router
from api.routers.events import router as events_router
from api.routers.health import router as health_router
from api.routers.ingest import router as ingest_router
from api.routers.search import router as search_router
from api.routers.security_ops import router as security_ops_router

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("soc_prime")


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforces maximum request body size before buffering in memory."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        override = getattr(request.app, "dependency_overrides", {}).get(get_settings)
        settings = override() if override else get_settings()
        max_body_bytes = settings.max_request_body_bytes

        # Check Content-Length header if present
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                length = int(content_length)
                if length > max_body_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "detail": (
                                f"Request body size {length} bytes exceeds "
                                f"maximum limit of {max_body_bytes} bytes"
                            )
                        },
                    )
            except ValueError:
                pass

        # Stream body and check actual received byte count
        body = await request.body()
        if len(body) > max_body_bytes:
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "detail": (f"Request body size exceeds maximum limit of {max_body_bytes} bytes")
                },
            )

        return await call_next(request)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Application startup and shutdown lifecycle management."""
    settings = get_settings()
    logger.info(
        "SOC Prime backend starting up: env=%s host=%s port=%d",
        settings.environment,
        settings.host,
        settings.port,
    )
    yield
    logger.info("SOC Prime backend shut down cleanly")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="SOC Prime Backend API",
        version="0.1.0",
        description="Evidence-first, AI-assisted Windows Security Monitoring System",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/api/v1/openapi.json",
        lifespan=lifespan,
    )

    # Request size limit middleware
    app.add_middleware(RequestSizeLimitMiddleware)

    # CORS allowlist middleware (restricted strictly to UI origin)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["*"],
    )

    # Mount routers under /api/v1
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(ingest_router, prefix="/api/v1")
    app.include_router(collector_push_router, prefix="/api/v1")
    app.include_router(collector_read_router, prefix="/api/v1")
    app.include_router(events_router, prefix="/api/v1")
    app.include_router(assistant_router, prefix="/api/v1")
    app.include_router(search_router, prefix="/api/v1")
    app.include_router(security_ops_router, prefix="/api/v1")

    return app


app = create_app()
