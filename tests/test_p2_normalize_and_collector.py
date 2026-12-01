"""Tests for Phase P2: Event XML normalization, quarantine, collector heartbeat, and raw-xml ingest API."""

import hashlib
import tempfile
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.config import Settings, get_settings
from api.dependencies import RateLimiter, get_event_store, get_ingest_rate_limiter
from api.main import app
from trace_soc.normalize import NormalizationError, normalize_evtx_xml
from trace_soc.schema import (
    ChannelCheckpointStatus,
    CheckpointResetRequest,
    CollectorHeartbeatRequest,
    QuarantinedEvent,
)
from trace_soc.store.sqlite import SqliteEventStore

VALID_COLLECTOR_TOKEN = "p2_test_token_secret_abcdef123456"

SECURITY_4688_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>
    <EventID>4688</EventID>
    <EventRecordID>1001</EventRecordID>
    <TimeCreated SystemTime='2026-11-30T10:15:30.1234567Z'/>
    <Channel>Security</Channel>
    <Computer>WIN11-LAB-VM</Computer>
    <Security UserID='S-1-5-18'/>
  </System>
  <EventData>
    <Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name='CommandLine'>cmd.exe /c whoami</Data>
    <Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data>
    <Data Name='TokenElevationType'>%%1936</Data>
  </EventData>
</Event>"""

SYSMON_1_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>
    <EventID>1</EventID>
    <EventRecordID>5002</EventRecordID>
    <TimeCreated SystemTime='2026-11-30T11:20:00.000000Z'/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>win11-lab-vm</Computer>
  </System>
  <EventData>
    <Data Name='UtcTime'>2026-11-30 11:20:00.000</Data>
    <Data Name='ProcessGuid'>{A1B2C3D4-E5F6-7890-1234-56789ABCDEF0}</Data>
    <Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name='CommandLine'>powershell.exe -NoProfile -Command "Get-Process"</Data>
    <Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>
    <Data Name='User'>WIN11-LAB-VM\\labuser</Data>
  </EventData>
</Event>"""


@pytest.fixture
def temp_store() -> Generator[SqliteEventStore, None, None]:
    """Provide an isolated SqliteEventStore for tests."""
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


# ==============================================================================
# 1. Normalization Tests
# ==============================================================================


def test_normalize_valid_security_4688() -> None:
    """Valid Security 4688 XML normalizes into expected canonical schema."""
    event = normalize_evtx_xml(SECURITY_4688_XML, source="collector")

    assert event.event_id == 4688
    assert event.record_id == 1001
    assert event.channel == "Security"
    assert event.host == "win11-lab-vm"  # lowercased
    assert event.provider == "Microsoft-Windows-Security-Auditing"
    assert event.sid == "S-1-5-18"
    assert event.event_time_utc == datetime(2026, 11, 30, 10, 15, 30, 123456, tzinfo=UTC)
    assert event.raw == SECURITY_4688_XML
    expected_hash = hashlib.sha256(SECURITY_4688_XML.encode("utf-8")).hexdigest()
    assert event.raw_sha256 == expected_hash
    assert event.data["command_line"] == "cmd.exe /c whoami"
    assert event.data["new_process_name"] == "C:\\Windows\\System32\\cmd.exe"
    assert event.event_uid.startswith("evt-")


def test_normalize_valid_sysmon_1() -> None:
    """Valid Sysmon Event ID 1 converts PascalCase EventData to snake_case."""
    event = normalize_evtx_xml(SYSMON_1_XML, source="collector")

    assert event.event_id == 1
    assert event.record_id == 5002
    assert event.channel == "Microsoft-Windows-Sysmon/Operational"
    assert event.provider == "Microsoft-Windows-Sysmon"
    assert event.data["image"] == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert event.data["command_line"] == 'powershell.exe -NoProfile -Command "Get-Process"'
    assert event.data["parent_image"] == "C:\\Windows\\explorer.exe"


def test_normalize_7_digit_system_time() -> None:
    """Windows 7-digit fractional second SystemTime (.1234567Z) parses cleanly."""
    event = normalize_evtx_xml(SECURITY_4688_XML)
    assert event.event_time_utc.microsecond == 123456
    assert event.event_time_utc.tzinfo == UTC


def test_normalize_missing_timezone_raises_error() -> None:
    """Timestamps without an explicit timezone must be rejected."""
    xml_no_tz = SECURITY_4688_XML.replace("2026-11-30T10:15:30.1234567Z", "2026-11-30T10:15:30")
    with pytest.raises(NormalizationError) as exc_info:
        normalize_evtx_xml(xml_no_tz)
    assert exc_info.value.error_code == "invalid_timestamp"


def test_normalize_envelope_channel_mismatch() -> None:
    """Envelope channel hint differing from XML System Channel triggers envelope_mismatch."""
    with pytest.raises(NormalizationError) as exc_info:
        normalize_evtx_xml(SECURITY_4688_XML, expected_channel="System")
    assert exc_info.value.error_code == "envelope_mismatch"


def test_normalize_envelope_record_id_mismatch() -> None:
    """Envelope record_id hint differing from XML EventRecordID triggers envelope_mismatch."""
    with pytest.raises(NormalizationError) as exc_info:
        normalize_evtx_xml(SECURITY_4688_XML, expected_record_id=9999)
    assert exc_info.value.error_code == "envelope_mismatch"


def test_normalize_empty_xml_raises() -> None:
    """Empty payload triggers an error."""
    with pytest.raises(NormalizationError):
        normalize_evtx_xml("")


def test_normalize_invalid_root_tag() -> None:
    """Root element other than <Event> raises invalid_root_tag."""
    xml = "<WrongRoot><System/></WrongRoot>"
    with pytest.raises(NormalizationError) as exc_info:
        normalize_evtx_xml(xml)
    assert exc_info.value.error_code == "invalid_root_tag"


def test_normalize_xxe_blocked() -> None:
    """XXE / entity expansion attempts are safely blocked by defusedxml."""
    xxe_xml = """<?xml version="1.0"?>
    <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    <Event><System><Provider Name="Test"/><EventID>1</EventID></System><EventData>&xxe;</EventData></Event>"""
    with pytest.raises(NormalizationError):
        normalize_evtx_xml(xxe_xml)


def test_normalize_missing_system_node() -> None:
    """Event missing mandatory <System> node raises missing_system_node."""
    xml = "<Event><EventData><Data Name='Foo'>Bar</Data></EventData></Event>"
    with pytest.raises(NormalizationError) as exc_info:
        normalize_evtx_xml(xml)
    assert exc_info.value.error_code == "missing_system_node"


def test_core_equivalence_across_sources() -> None:
    """Normalizing identical payload with different source yields identical event_uid and core dict."""
    ev_col = normalize_evtx_xml(SECURITY_4688_XML, source="collector")
    ev_upl = normalize_evtx_xml(SECURITY_4688_XML, source="upload")

    assert ev_col.event_uid == ev_upl.event_uid
    core_col = ev_col.core()
    core_upl = ev_upl.core()
    assert core_col["event_uid"] == core_upl["event_uid"]
    assert core_col["host"] == core_upl["host"]
    assert core_col["event_id"] == core_upl["event_id"]
    assert core_col["record_id"] == core_upl["record_id"]


# ==============================================================================
# 2. Store Mixed Batch & Quarantine Tests
# ==============================================================================


def test_store_add_mixed_batch(temp_store: SqliteEventStore) -> None:
    """add_mixed_batch inserts valid events and records quarantine entries atomically."""
    ev1 = normalize_evtx_xml(SECURITY_4688_XML)
    raw_payload = "<Malformed>Test</Malformed>"
    q1 = QuarantinedEvent(
        quarantine_uid="q-test-001",
        batch_id="batch-01",
        collector_id="win11-col-1",
        channel_hint="Security",
        record_id_hint=9999,
        raw_payload=raw_payload,
        raw_sha256=hashlib.sha256(raw_payload.encode()).hexdigest(),
        error_code="invalid_root_tag",
        error_detail="Root tag is not Event",
    )

    accepted, duplicates = temp_store.add_mixed_batch(events=[ev1], quarantined=[q1])
    assert ev1.event_uid in accepted
    assert len(duplicates) == 0

    # Retrieve valid event
    stored_ev = temp_store.get(ev1.event_uid)
    assert stored_ev is not None
    assert stored_ev.host == "win11-lab-vm"

    # Retrieve quarantined record
    stored_q = temp_store.get_quarantined("q-test-001")
    assert stored_q is not None
    assert stored_q.error_code == "invalid_root_tag"
    assert stored_q.collector_id == "win11-col-1"

    # Listing quarantined
    q_list = temp_store.list_quarantined(limit=10)
    assert len(q_list) == 1
    assert q_list[0].quarantine_uid == "q-test-001"

    # Second submission: ev1 should be detected as duplicate
    accepted_2, duplicates_2 = temp_store.add_mixed_batch(events=[ev1], quarantined=[])
    assert len(accepted_2) == 0
    assert ev1.event_uid in duplicates_2


# ==============================================================================
# 3. Collector Heartbeat & Checkpoint Reset Store Tests
# ==============================================================================


def test_collector_heartbeat_and_status(temp_store: SqliteEventStore) -> None:
    """Heartbeat upserts collector health, computes lag, and lists collectors."""
    hb = CollectorHeartbeatRequest(
        collector_id="col-win11-01",
        host="win11-lab-vm",
        status="healthy",
        channels=[
            ChannelCheckpointStatus(channel="Security", last_record_id=1050, lag_events=12),
            ChannelCheckpointStatus(
                channel="Microsoft-Windows-Sysmon/Operational",
                last_record_id=5020,
                lag_events=0,
            ),
        ],
        collector_version="1.0.0",
    )

    status_resp = temp_store.record_heartbeat(hb)
    assert status_resp.collector_id == "col-win11-01"
    assert status_resp.total_lag_events == 12
    assert status_resp.status == "healthy"
    assert status_resp.resource_usage is None

    # List collectors
    collectors = temp_store.list_collectors(offline_threshold_seconds=120)
    assert len(collectors) == 1
    assert collectors[0].collector_id == "col-win11-01"
    assert collectors[0].total_lag_events == 12


def test_collector_heartbeat_with_resource_usage(
    temp_store: SqliteEventStore, test_client: TestClient
) -> None:
    """Heartbeat accepts optional resource_usage telemetry and preserves backwards compatibility."""
    tx_time = "2026-12-01T09:10:00Z"
    hb_payload = {
        "collector_id": "col-win10-sensor",
        "host": "WIN10-LAB-VM",
        "status": "healthy",
        "collector_version": "1.1.0",
        "channels": [
            {"channel": "Security", "last_record_id": 250, "lag_events": 0},
        ],
        "resource_usage": {
            "cpu_time_seconds": 1.45,
            "working_set_mb": 48.25,
            "private_memory_mb": 42.10,
            "uptime_seconds": 300.0,
            "events_sent_session": 18,
            "last_successful_tx_utc": tx_time,
            "process_priority": "BelowNormal",
        },
    }

    hb_res = test_client.post(
        "/api/v1/collectors/heartbeat",
        json=hb_payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert hb_res.status_code == 200
    body = hb_res.json()
    assert body["collector_id"] == "col-win10-sensor"
    assert body["resource_usage"]["working_set_mb"] == 48.25
    assert body["resource_usage"]["events_sent_session"] == 18

    list_res = test_client.get("/api/v1/collectors")
    assert list_res.status_code == 200
    cols = list_res.json()
    matched = [c for c in cols if c["collector_id"] == "col-win10-sensor"]
    assert len(matched) == 1
    assert matched[0]["resource_usage"]["cpu_time_seconds"] == 1.45
    assert matched[0]["resource_usage"]["process_priority"] == "BelowNormal"

    # Subsequent heartbeat omitting resource_usage preserves existing record cleanly
    res2 = test_client.post(
        "/api/v1/collectors/heartbeat",
        json={
            "collector_id": "col-win10-sensor",
            "host": "WIN10-LAB-VM",
            "status": "healthy",
            "channels": [{"channel": "Security", "last_record_id": 260, "lag_events": 0}],
        },
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res2.status_code == 200
    assert res2.json()["resource_usage"]["working_set_mb"] == 48.25


def test_collector_checkpoint_reset_notice(temp_store: SqliteEventStore) -> None:
    """Checkpoint reset persists an idempotent notice linked to collector."""
    # First record a collector
    hb = CollectorHeartbeatRequest(
        collector_id="col-win11-02",
        host="win11-lab-vm",
        status="healthy",
        channels=[ChannelCheckpointStatus(channel="Security", last_record_id=5000, lag_events=0)],
        collector_version="1.0.0",
    )
    temp_store.record_heartbeat(hb)

    notice_req = CheckpointResetRequest(
        collector_id="col-win11-02",
        host="win11-lab-vm",
        channel="Security",
        reason="log_clear",
        previous_checkpoint=5000,
        observed_record_id=1,
    )

    notice1 = temp_store.record_checkpoint_reset(notice_req)
    assert notice1.reason == "log_clear"
    assert notice1.channel == "Security"

    # Idempotent re-send of same event record notice
    notice2 = temp_store.record_checkpoint_reset(notice_req)
    assert notice1.notice_uid == notice2.notice_uid

    # Check that collector listing reflects recent notices
    collectors = temp_store.list_collectors()
    assert len(collectors[0].recent_notices) >= 1
    assert collectors[0].recent_notices[0].reason == "log_clear"


# ==============================================================================
# 4. Raw-XML Ingestion & Collector API Router Tests
# ==============================================================================


def test_api_raw_xml_ingest_success(test_client: TestClient) -> None:
    """Valid raw-xml batch returns 200 acknowledged with accepted outcomes."""
    payload = {
        "batch_id": "test-batch-001",
        "collector_id": "win11-lab-vm-01",
        "events": [
            {
                "channel": "Security",
                "record_id": 1001,
                "raw_xml": SECURITY_4688_XML,
            }
        ],
    }

    response = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["acknowledged"] is True
    assert data["accepted"] == 1
    assert data["duplicates"] == 0
    assert data["quarantined"] == 0
    assert data["status"] == "success"
    assert len(data["results"]) == 1
    assert data["results"][0]["outcome"] == "accepted"


def test_api_raw_xml_duplicate_handling(test_client: TestClient) -> None:
    """Re-submitting the same batch acknowledges duplicate outcome."""
    payload = {
        "batch_id": "test-batch-002",
        "collector_id": "win11-lab-vm-01",
        "events": [
            {
                "channel": "Security",
                "record_id": 1001,
                "raw_xml": SECURITY_4688_XML,
            }
        ],
    }

    # First attempt
    res1 = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res1.status_code == 200
    assert res1.json()["accepted"] == 1

    # Second attempt
    res2 = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res2.status_code == 200
    data = res2.json()
    assert data["acknowledged"] is True
    assert data["duplicates"] == 1
    assert data["accepted"] == 0
    assert data["status"] == "duplicate"
    assert data["results"][0]["outcome"] == "duplicate"


def test_api_raw_xml_quarantine_malformed_xml(test_client: TestClient) -> None:
    """Malformed XML envelope is quarantined rather than aborting batch."""
    payload = {
        "batch_id": "test-batch-003",
        "collector_id": "win11-lab-vm-01",
        "events": [
            {
                "channel": "Security",
                "record_id": 9999,
                "raw_xml": "<Malformed>Not real XML</Malformed>",
            }
        ],
    }

    response = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["acknowledged"] is True
    assert data["quarantined"] == 1
    assert data["status"] == "quarantined"
    assert data["results"][0]["outcome"] == "quarantined"


def test_api_raw_xml_auth_enforcement(test_client: TestClient) -> None:
    """Missing or invalid token returns 401 or 403."""
    payload = {
        "batch_id": "test-batch-004",
        "collector_id": "win11-lab-vm-01",
        "events": [],
    }

    # Missing Authorization header
    res_no_auth = test_client.post("/api/v1/ingest/raw-xml", json=payload)
    assert res_no_auth.status_code == 401

    # Invalid token
    res_bad_auth = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": "Bearer wrong_token_value"},
    )
    assert res_bad_auth.status_code == 403


def test_api_raw_xml_batch_size_limit(test_client: TestClient) -> None:
    """Batch exceeding max_batch_size returns 400 Bad Request."""
    payload = {
        "batch_id": "test-batch-oversized",
        "collector_id": "win11-lab-vm-01",
        "events": [
            {
                "channel": "Security",
                "record_id": idx,
                "raw_xml": SECURITY_4688_XML,
            }
            for idx in range(15)  # settings has max_batch_size=10
        ],
    }

    response = test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert response.status_code == 400
    assert "exceeds maximum allowed limit" in response.json()["detail"]


def test_api_collector_heartbeat_and_read(test_client: TestClient) -> None:
    """Heartbeat route on push router works and read router lists collectors."""
    hb_payload = {
        "collector_id": "col-api-01",
        "host": "win11-lab-vm",
        "status": "healthy",
        "channels": [
            {"channel": "Security", "last_record_id": 100, "lag_events": 5},
        ],
        "collector_version": "1.0.0",
    }

    hb_res = test_client.post(
        "/api/v1/collectors/heartbeat",
        json=hb_payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert hb_res.status_code == 200
    assert hb_res.json()["collector_id"] == "col-api-01"

    # Query collector listing
    list_res = test_client.get("/api/v1/collectors")
    assert list_res.status_code == 200
    cols = list_res.json()
    assert len(cols) == 1
    assert cols[0]["collector_id"] == "col-api-01"


def test_api_collector_checkpoint_reset_route(test_client: TestClient) -> None:
    """Checkpoint reset notice can be posted via the API."""
    reset_payload = {
        "collector_id": "col-api-02",
        "host": "win11-lab-vm",
        "channel": "Security",
        "reason": "log_clear",
        "previous_checkpoint": 1050,
        "observed_record_id": 1,
    }

    res = test_client.post(
        "/api/v1/collectors/checkpoint-reset",
        json=reset_payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["reason"] == "log_clear"
    assert data["collector_id"] == "col-api-02"


def test_api_quarantined_listing_route(test_client: TestClient) -> None:
    """Quarantined events can be listed via GET /api/v1/collectors/quarantined."""
    # First send malformed XML to quarantine it
    payload = {
        "batch_id": "test-batch-q-list",
        "collector_id": "win11-col-q",
        "events": [
            {
                "channel": "Security",
                "record_id": 1,
                "raw_xml": "<BadRoot/>",
            }
        ],
    }
    test_client.post(
        "/api/v1/ingest/raw-xml",
        json=payload,
        headers={"Authorization": f"Bearer {VALID_COLLECTOR_TOKEN}"},
    )

    # Read quarantined list
    res = test_client.get("/api/v1/collectors/quarantined")
    assert res.status_code == 200
    q_events = res.json()
    assert len(q_events) >= 1
    assert q_events[0]["collector_id"] == "win11-col-q"


def test_scoped_collector_app_routes(temp_store: SqliteEventStore) -> None:
    """The dedicated collector_app exposes push routes and health, but NOT read/control routes."""
    from api.collector_app import collector_app

    def override_settings() -> Settings:
        return Settings(
            collector_token=VALID_COLLECTOR_TOKEN,  # type: ignore[arg-type]
            database_url=temp_store.db_url,
            max_batch_size=10,
        )

    def override_store() -> SqliteEventStore:
        return temp_store

    def override_limiter() -> RateLimiter:
        return RateLimiter(requests_per_minute=100)

    collector_app.dependency_overrides[get_settings] = override_settings
    collector_app.dependency_overrides[get_event_store] = override_store
    collector_app.dependency_overrides[get_ingest_rate_limiter] = override_limiter

    with TestClient(collector_app) as client:
        # Health check is exposed
        res_health = client.get("/api/v1/health")
        assert res_health.status_code == 200

        # Read routes are NOT exposed on collector_app (404)
        res_read = client.get("/api/v1/collectors")
        assert res_read.status_code == 404

        # Docs / OpenAPI are NOT exposed
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

    collector_app.dependency_overrides.clear()
