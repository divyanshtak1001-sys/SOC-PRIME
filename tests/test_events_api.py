"""Tests for control-plane Events read, summary, search filters, SSE stream, and listener isolation."""

import json
import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.collector_app import collector_app
from api.config import Settings, get_settings
from api.dependencies import (
    RateLimiter,
    get_api_rate_limiter,
    get_event_store,
    get_ingest_rate_limiter,
)
from api.main import app
from trace_soc.normalize import normalize_evtx_xml
from trace_soc.store.sqlite import SqliteEventStore

VALID_TOKEN = "events_test_token_secret_xyz"


def _make_xml(
    *,
    host: str,
    channel: str,
    event_id: int,
    record_id: int,
    ts: str,
    cmd: str,
    sid: str = "S-1-5-18",
) -> str:
    return f"""<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>{event_id}</EventID>
    <EventRecordID>{record_id}</EventRecordID>
    <TimeCreated SystemTime='{ts}'/>
    <Channel>{channel}</Channel>
    <Computer>{host}</Computer>
    <Security UserID='{sid}'/>
  </System>
  <EventData>
    <Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name='CommandLine'>{cmd}</Data>
  </EventData>
</Event>"""


@pytest.fixture
def isolated_store() -> Generator[SqliteEventStore, None, None]:
    """Temporary SQLite store."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    store = SqliteEventStore(db_url=f"sqlite:///{db_path}")
    yield store
    store.close()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()


@pytest.fixture
def client(isolated_store: SqliteEventStore) -> Generator[TestClient, None, None]:
    """TestClient for main control-plane app."""

    def override_settings() -> Settings:
        return Settings(
            collector_token=VALID_TOKEN,  # type: ignore[arg-type]
            database_url=isolated_store.db_url,
            rate_limit_api=200,
            rate_limit_ingest=200,
        )

    app.dependency_overrides[get_settings] = override_settings
    app.dependency_overrides[get_event_store] = lambda: isolated_store
    app.dependency_overrides[get_api_rate_limiter] = lambda: RateLimiter(200)
    app.dependency_overrides[get_ingest_rate_limiter] = lambda: RateLimiter(200)

    with TestClient(app) as tc:
        yield tc

    app.dependency_overrides.clear()


def test_events_empty_state_and_summary(client: TestClient) -> None:
    """Empty store returns 0 counts and empty events list without synthetic data."""
    res = client.get("/api/v1/events")
    assert res.status_code == 200
    body = res.json()
    assert body["events"] == []
    assert body["total_matching"] == 0
    assert body["next_cursor"] is None

    sum_res = client.get("/api/v1/events/summary")
    assert sum_res.status_code == 200
    sbody = sum_res.json()
    assert sbody["total_events"] == 0
    assert sbody["channels"] == []


def test_events_filters_and_cursor_pagination(
    client: TestClient, isolated_store: SqliteEventStore
) -> None:
    """Filters and cursor pagination return matching events without skips or duplicates."""
    events = [
        normalize_evtx_xml(
            _make_xml(
                host="win10-home-01",
                channel="Security",
                event_id=4688,
                record_id=101,
                ts="2026-12-01T10:00:01Z",
                cmd="whoami /all",
                sid="S-1-5-21-1001",
            )
        ),
        normalize_evtx_xml(
            _make_xml(
                host="win10-home-01",
                channel="System",
                event_id=7045,
                record_id=102,
                ts="2026-12-01T10:00:02Z",
                cmd="sc.exe create svc",
                sid="S-1-5-18",
            )
        ),
        normalize_evtx_xml(
            _make_xml(
                host="win10-home-02",
                channel="Security",
                event_id=4624,
                record_id=103,
                ts="2026-12-01T10:00:03Z",
                cmd="powershell.exe -NoProfile",
                sid="S-1-5-21-1002",
            )
        ),
    ]
    isolated_store.add_batch(events)

    # Filter by event_id
    r_eid = client.get("/api/v1/events", params={"event_id": 4688})
    assert r_eid.status_code == 200
    assert r_eid.json()["total_matching"] == 1
    assert r_eid.json()["events"][0]["event_id"] == 4688

    # Filter by process substring
    r_proc = client.get("/api/v1/events", params={"process": "powershell.exe"})
    assert r_proc.status_code == 200
    assert r_proc.json()["total_matching"] == 1
    assert r_proc.json()["events"][0]["host"] == "win10-home-02"

    # Filter by SID
    r_sid = client.get("/api/v1/events", params={"sid": "S-1-5-21-1001"})
    assert r_sid.status_code == 200
    assert len(r_sid.json()["events"]) == 1

    # Cursor pagination with limit=2 over 3 events
    p1 = client.get("/api/v1/events", params={"limit": 2}).json()
    assert len(p1["events"]) == 2
    assert p1["next_cursor"] is not None
    p2 = client.get("/api/v1/events", params={"limit": 2, "cursor": p1["next_cursor"]}).json()
    assert len(p2["events"]) == 1
    assert p2["next_cursor"] is None

    all_uids = [e["event_uid"] for e in p1["events"]] + [e["event_uid"] for e in p2["events"]]
    assert len(set(all_uids)) == 3

    # Detail endpoint
    uid = all_uids[0]
    detail = client.get(f"/api/v1/events/{uid}")
    assert detail.status_code == 200
    assert detail.json()["event_uid"] == uid
    assert "<Event " in detail.json()["raw"]

    # Missing event UID returns 404
    assert client.get("/api/v1/events/evt-doesnotexist").status_code == 404

    # Summary matches total 3
    summary = client.get("/api/v1/events/summary").json()
    assert summary["total_events"] == 3
    assert len(summary["active_hosts"]) == 2


def test_sse_stream_emits_and_resumes_events(
    client: TestClient, isolated_store: SqliteEventStore
) -> None:
    """SSE stream emits stored events after cursor and respects Last-Event-ID resume."""
    ev1 = normalize_evtx_xml(
        _make_xml(
            host="win10-home-01",
            channel="Security",
            event_id=4688,
            record_id=201,
            ts="2026-12-01T10:05:00Z",
            cmd="net user",
        )
    )
    ev2 = normalize_evtx_xml(
        _make_xml(
            host="win10-home-01",
            channel="Security",
            event_id=4688,
            record_id=202,
            ts="2026-12-01T10:05:05Z",
            cmd="whoami",
        )
    )
    isolated_store.add_batch([ev1, ev2])

    # Stream from after_id=0 with max_events=2
    with client.stream("GET", "/api/v1/stream", params={"after_id": 0, "max_events": 2}) as resp:
        assert resp.status_code == 200
        lines = [line for line in resp.iter_lines() if line]

    data_lines = [ln for ln in lines if ln.startswith("data: ")]
    assert len(data_lines) == 2
    first_payload = json.loads(data_lines[0].removeprefix("data: "))
    second_payload = json.loads(data_lines[1].removeprefix("data: "))
    assert first_payload["event_uid"] == ev1.event_uid
    assert second_payload["event_uid"] == ev2.event_uid

    # Resume using Last-Event-ID=1 should emit ONLY ev2
    with client.stream(
        "GET",
        "/api/v1/stream",
        params={"max_events": 1},
        headers={"Last-Event-ID": "1"},
    ) as resp_resume:
        assert resp_resume.status_code == 200
        resume_data = [
            ln for ln in resp_resume.iter_lines() if isinstance(ln, str) and ln.startswith("data: ")
        ]
    assert len(resume_data) == 1
    assert json.loads(resume_data[0].removeprefix("data: "))["event_uid"] == ev2.event_uid


def test_collector_app_never_exposes_events_read_routes(isolated_store: SqliteEventStore) -> None:
    """Scoped collector_app on port 8001 must NOT expose /api/v1/events or /api/v1/stream."""
    collector_app.dependency_overrides[get_event_store] = lambda: isolated_store
    with TestClient(collector_app) as tc:
        assert tc.get("/api/v1/events").status_code == 404
        assert tc.get("/api/v1/events/summary").status_code == 404
        assert tc.get("/api/v1/stream").status_code == 404
    collector_app.dependency_overrides.clear()
