"""Tests for FastAPI ingestion endpoint POST /api/v1/ingest/events and health check."""

import tempfile
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.config import Settings, get_settings
from api.dependencies import RateLimiter, get_event_store, get_ingest_rate_limiter
from api.main import app
from trace_soc.schema import NormalizedEvent
from trace_soc.store.sqlite import SqliteEventStore

VALID_COLLECTOR_TOKEN = "test_collector_token_secret_12345"


@pytest.fixture
def temp_store() -> Generator[SqliteEventStore, None, None]:
    """Provide an isolated SqliteEventStore for API tests."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    store = SqliteEventStore(db_url=f"sqlite:///{db_path}")
    yield store
    store.close()
    p = Path(db_path)
    if p.exists():
        p.unlink()
    wal = Path(f"{db_path}-wal")
    if wal.exists():
        wal.unlink()
    shm = Path(f"{db_path}-shm")
    if shm.exists():
        shm.unlink()


@pytest.fixture
def test_client(temp_store: SqliteEventStore) -> Generator[TestClient, None, None]:
    """Configure TestClient with test settings and isolated store."""

    def override_settings() -> Settings:
        return Settings(
            collector_token=VALID_COLLECTOR_TOKEN,  # type: ignore[arg-type]
            database_url=temp_store.db_url,
            max_batch_size=10,
            max_request_body_bytes=50000,
            rate_limit_ingest=100,
        )

    def override_store() -> SqliteEventStore:
        return temp_store

    def override_limiter() -> RateLimiter:
        return RateLimiter(requests_per_minute=100)

    app.dependency_overrides[get_settings] = override_settings
    app.dependency_overrides[get_event_store] = override_store
    app.dependency_overrides[get_ingest_rate_limiter] = override_limiter

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()


def make_event_dict(record_id: int, host: str = "win11-vm") -> dict[str, Any]:
    """Helper to generate a valid event dictionary for API JSON requests."""
    mins, secs = divmod(record_id, 60)
    hrs, mins = divmod(mins, 60)
    t = f"2026-11-30T{10 + hrs:02d}:{mins:02d}:{secs:02d}Z"
    raw_text = f"<Event record='{record_id}'><Host>{host}</Host></Event>"
    evt = NormalizedEvent(
        event_uid="",
        event_time_utc=t,  # type: ignore[arg-type]
        original_timestamp=t,
        source="collector",
        host=host,
        channel="Security",
        event_id=4688,
        record_id=record_id,
        data={"CommandLine": f"cmd.exe /c step_{record_id}"},
        raw_sha256="",
        raw=raw_text,
    )
    return evt.model_dump(mode="json")


def test_authenticated_ingest_success(test_client: TestClient) -> None:
    """Verify valid authenticated request returns 200 and accepts events."""
    payload = {
        "batch_id": "batch-001",
        "events": [make_event_dict(1), make_event_dict(2)],
    }
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["batch_id"] == "batch-001"
    assert data["status"] == "success"
    assert data["received"] == 2
    assert data["accepted"] == 2
    assert data["duplicates"] == 0
    assert data["rejected"] == 0


def test_missing_collector_token_rejected(test_client: TestClient) -> None:
    """Verify request without Authorization header returns 401 Unauthorized."""
    payload = {"batch_id": "batch-002", "events": [make_event_dict(3)]}
    response = test_client.post("/api/v1/ingest/events", json=payload)
    assert response.status_code == 401
    assert "Missing collector authentication token" in response.json()["detail"]


def test_invalid_collector_token_rejected(test_client: TestClient) -> None:
    """Verify request with incorrect token returns 403 Forbidden."""
    payload = {"batch_id": "batch-003", "events": [make_event_dict(4)]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": "Bearer wrong_secret_token"},
    )
    assert response.status_code == 403
    assert "Invalid collector authentication token" in response.json()["detail"]


def test_invalid_event_schema_rejected(test_client: TestClient) -> None:
    """Verify malformed event payload is rejected with 422 Unprocessable Entity."""
    bad_event = make_event_dict(5)
    del bad_event["event_id"]  # Missing required field

    payload = {"batch_id": "batch-004", "events": [bad_event]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 422


def test_missing_event_timestamp_rejected(test_client: TestClient) -> None:
    """Verify event missing event_time_utc is rejected with 422."""
    bad_event = make_event_dict(60)
    del bad_event["event_time_utc"]

    payload = {"batch_id": "batch-missing-ts", "events": [bad_event]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 422


def test_missing_timestamp_timezone_rejected(test_client: TestClient) -> None:
    """Verify event with timezone-naive timestamp is rejected (Rule R6)."""
    bad_event = make_event_dict(6)
    bad_event["event_time_utc"] = "2026-11-30 10:00:00"  # No timezone

    payload = {"batch_id": "batch-005", "events": [bad_event]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 422


def test_batch_exceeding_max_batch_size_rejected(test_client: TestClient) -> None:
    """Verify batch with event count > max_batch_size returns 400 Bad Request."""
    # max_batch_size was set to 10 in fixture
    events = [make_event_dict(i) for i in range(15)]
    payload = {"batch_id": "batch-006", "events": events}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 400
    assert "exceeds maximum allowed limit" in response.json()["detail"]


def test_oversized_payload_rejected(test_client: TestClient) -> None:
    """Verify request larger than max_request_body_bytes returns 413 Payload Too Large."""
    # max_request_body_bytes was set to 50000 in fixture
    large_raw = "<Event>" + ("A" * 60000) + "</Event>"
    event = make_event_dict(7)
    event["raw"] = large_raw
    event["raw_sha256"] = ""
    # Re-normalize to get proper hash
    norm = NormalizedEvent(**event)
    payload = {"batch_id": "batch-007", "events": [norm.model_dump(mode="json")]}

    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 413
    assert "exceeds maximum limit" in response.json()["detail"]


def test_duplicate_and_partial_batches(test_client: TestClient) -> None:
    """Verify exact duplicate batch and mixed batch return correct counts and status."""
    e10 = make_event_dict(10)
    e11 = make_event_dict(11)

    # 1. Ingest initial batch: success
    res1 = test_client.post(
        "/api/v1/ingest/events",
        json={"batch_id": "batch-init", "events": [e10, e11]},
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res1.status_code == 200
    assert res1.json()["status"] == "success"
    assert res1.json()["accepted"] == 2
    assert res1.json()["duplicates"] == 0

    # 2. Re-ingest same batch: duplicate status, 0 accepted, 2 duplicates
    res2 = test_client.post(
        "/api/v1/ingest/events",
        json={"batch_id": "batch-repeat", "events": [e10, e11]},
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res2.status_code == 200
    assert res2.json()["status"] == "duplicate"
    assert res2.json()["accepted"] == 0
    assert res2.json()["duplicates"] == 2

    # 3. Mixed batch (1 existing + 1 new): partial status
    e12 = make_event_dict(12)
    res3 = test_client.post(
        "/api/v1/ingest/events",
        json={"batch_id": "batch-mixed", "events": [e10, e12]},
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res3.status_code == 200
    assert res3.json()["status"] == "partial"
    assert res3.json()["accepted"] == 1
    assert res3.json()["duplicates"] == 1


def test_rate_limiting_behavior(test_client: TestClient) -> None:
    """Verify rate limiter blocks requests exceeding the configured rate."""
    # Override limiter with very low limit (2 per minute)
    low_limiter = RateLimiter(requests_per_minute=2)
    app.dependency_overrides[get_ingest_rate_limiter] = lambda: low_limiter

    payload = {"batch_id": "batch-rate", "events": [make_event_dict(20)]}
    headers = {"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"}

    # Request 1: OK
    r1 = test_client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert r1.status_code == 200

    # Request 2: OK
    r2 = test_client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert r2.status_code == 200

    # Request 3: Rate limited (429)
    r3 = test_client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert r3.status_code == 429
    assert r3.headers.get("Retry-After") is not None
    assert "Rate limit exceeded" in r3.json()["detail"]


def test_health_endpoint(test_client: TestClient) -> None:
    """Verify GET /api/v1/health and /api/v1/ready return ok status and database WAL state."""
    response = test_client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["ready"] is True
    assert data["version"] == "0.1.0"
    assert data["database"] == "connected"
    assert data["wal_mode"] is True
    assert data["collector_auth_configured"] is True
    assert data["ingest_available"] is True
    assert data["sse_available"] is True

    ready_resp = test_client.get("/api/v1/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["ready"] is True

    # Unconfigured collector token makes /ready fail closed (503)
    app.dependency_overrides[get_settings] = lambda: Settings(collector_token="")  # type: ignore[arg-type]
    unready_resp = test_client.get("/api/v1/ready")
    assert unready_resp.status_code == 503
    assert unready_resp.json()["ready"] is False


def test_unconfigured_collector_token_fails_closed(test_client: TestClient) -> None:
    """Verify endpoint fails closed (503) when SOC_PRIME_COLLECTOR_TOKEN is unset."""
    app.dependency_overrides[get_settings] = lambda: Settings(collector_token="")  # type: ignore[arg-type]
    payload = {"batch_id": "batch-unconfigured", "events": [make_event_dict(1)]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": "Bearer any_token"},
    )
    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_storage_failure_returns_safe_500(test_client: TestClient) -> None:
    """Verify unexpected storage failure returns 500 without leaking secrets or raw logs."""

    class FailingStore:
        def add_batch(self, events: list[NormalizedEvent]) -> tuple[int, int]:
            raise RuntimeError("sqlite3.OperationalError: database is locked /secret/path")

    app.dependency_overrides[get_event_store] = lambda: FailingStore()
    payload = {"batch_id": "batch-fail", "events": [make_event_dict(99)]}
    response = test_client.post(
        "/api/v1/ingest/events",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 500
    detail = response.json()["detail"]
    assert detail == "Internal storage error while persisting event batch"
    assert "/secret/path" not in detail
    assert VALID_COLLECTOR_TOKEN not in detail
