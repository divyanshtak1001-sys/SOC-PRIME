"""FastAPI dependencies for authentication, store access, and rate limiting."""

import secrets
import time
from collections import defaultdict
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status

from api.config import Settings, get_settings
from trace_soc.store.base import EventStore
from trace_soc.store.sqlite import SqliteEventStore

# Global store singleton
_global_store: EventStore | None = None


def get_event_store(settings: Annotated[Settings, Depends(get_settings)]) -> EventStore:
    """Provide the application EventStore implementation."""
    global _global_store
    if _global_store is None:
        _global_store = SqliteEventStore(db_url=settings.database_url)
    return _global_store


def set_event_store(store: EventStore | None) -> None:
    """Set or override the global store (useful for testing)."""
    global _global_store
    _global_store = store


def verify_collector_token(
    authorization: Annotated[str | None, Header()] = None,
    settings: Annotated[Settings, Depends(get_settings)] = None,  # type: ignore[assignment]
) -> str:
    """Verify collector bearer token using constant-time comparison.

    Never logs or exposes the token value.
    Raises 401 if missing, 403 if invalid.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing collector authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization scheme; Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expected_token = settings.collector_token.get_secret_value().strip()
    if not expected_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Collector authentication is not configured",
        )

    # Use secrets.compare_digest to prevent timing attacks
    if not secrets.compare_digest(token.strip(), expected_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid collector authentication token",
        )

    return token


class RateLimiter:
    """In-memory sliding window rate limiter."""

    def __init__(self, requests_per_minute: int = 60) -> None:
        self.requests_per_minute = requests_per_minute
        self.window_seconds = 60.0
        # Map client identifier (IP or token prefix) to list of request timestamps
        self.requests: dict[str, list[float]] = defaultdict(list)

    def check(self, request: Request, key: str | None = None) -> None:
        client_key = key or (request.client.host if request.client else "unknown")
        now = time.time()
        window_start = now - self.window_seconds

        # Prune old timestamps
        timestamps = [t for t in self.requests[client_key] if t > window_start]
        self.requests[client_key] = timestamps

        if len(timestamps) >= self.requests_per_minute:
            retry_after = int(self.window_seconds - (now - timestamps[0])) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(max(1, retry_after))},
            )

        self.requests[client_key].append(now)


_ingest_rate_limiter = RateLimiter(requests_per_minute=60)
_api_rate_limiter = RateLimiter(requests_per_minute=120)


def get_ingest_rate_limiter(
    settings: Annotated[Settings, Depends(get_settings)],
) -> RateLimiter:
    """Rate limiter for ingestion endpoints."""
    global _ingest_rate_limiter
    if _ingest_rate_limiter.requests_per_minute != settings.rate_limit_ingest:
        _ingest_rate_limiter = RateLimiter(requests_per_minute=settings.rate_limit_ingest)
    return _ingest_rate_limiter


def get_api_rate_limiter(
    settings: Annotated[Settings, Depends(get_settings)],
) -> RateLimiter:
    """Rate limiter for control-plane read/query endpoints."""
    global _api_rate_limiter
    if _api_rate_limiter.requests_per_minute != settings.rate_limit_api:
        _api_rate_limiter = RateLimiter(requests_per_minute=settings.rate_limit_api)
    return _api_rate_limiter
