"""Cross-module workflow tests against isolated SQLite telemetry."""

import tempfile
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from api.config import Settings, get_settings
from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from api.main import app
from api.routers.security_ops import _configured_channels
from trace_soc.normalize import normalize_evtx_xml
from trace_soc.store.models import AlertModel
from trace_soc.store.sqlite import SqliteEventStore


@pytest.fixture
def ops_client() -> Generator[tuple[TestClient, SqliteEventStore], None, None]:
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as handle:
        path = handle.name
    store = SqliteEventStore(db_url=f"sqlite:///{path}")
    now = datetime.now(UTC).isoformat()
    raw = f"""<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>1102</EventID>
    <EventRecordID>881</EventRecordID><TimeCreated SystemTime='{now}'/><Channel>Security</Channel>
    <Computer>ops-test-host</Computer></System><EventData><Data Name='SubjectUserName'>analyst-test</Data></EventData></Event>"""
    store.add(normalize_evtx_xml(raw))
    app.dependency_overrides[get_event_store] = lambda: store
    app.dependency_overrides[get_api_rate_limiter] = lambda: RateLimiter(200)
    app.dependency_overrides[get_settings] = lambda: Settings(collector_token="test-token")
    with TestClient(app) as client:
        yield client, store
    app.dependency_overrides.clear()
    store.close()
    for suffix in ("", "-wal", "-shm"):
        Path(f"{path}{suffix}").unlink(missing_ok=True)


def test_findings_alert_status_and_case_lifecycle_are_persistent(ops_client) -> None:
    client, _store = ops_client
    page = client.get("/api/v1/findings?window_minutes=60")
    assert page.status_code == 200
    body = page.json()
    assert body["evaluation"]["total_eligible_events"] == 1
    assert body["evaluation"]["evaluated_events"] == 1
    assert body["evaluation"]["rules_executed"] >= 5
    assert body["items"][0]["finding"]["rule_id"] == "socp-log-cleared"

    alert_uid = body["items"][0]["finding"]["alert_uid"]
    ack = client.patch(f"/api/v1/alerts/{alert_uid}", json={"status": "acknowledged"})
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    assert client.get("/api/v1/alerts?window_minutes=60").json()[0]["history"][-1]["status"] == "acknowledged"
    feedback = client.patch(f"/api/v1/alerts/{alert_uid}/feedback", json={"verdict": "false_positive"})
    assert feedback.status_code == 200
    assert feedback.json()["verdict"] == "false_positive"
    assert feedback.json()["history"][-1]["verdict"] == "false_positive"
    metrics = client.get("/api/v1/detections/analytics?window_minutes=60").json()
    assert metrics["alert_feedback_counts"]["false_positive"] == 1

    cases = client.get("/api/v1/cases?window_minutes=60")
    assert cases.status_code == 200
    assert len(cases.json()) == 1
    case_id = cases.json()[0]["case_id"]
    updated = client.patch(f"/api/v1/cases/{case_id}", json={"status": "investigating", "note": "Review the cited event."})
    assert updated.status_code == 200
    assert updated.json()["status"] == "investigating"
    assert updated.json()["notes"][0]["text"] == "Review the cited event."


def test_graph_analytics_and_report_use_real_event_refs(ops_client) -> None:
    client, store = ops_client
    graph = client.get("/api/v1/attack-graph?window_minutes=60")
    assert graph.status_code == 200
    graph_body = graph.json()
    event = next(node for node in graph_body["nodes"] if node["type"] == "event")
    assert event["evidence_event_uids"]
    assert {edge["origin"] for edge in graph_body["edges"]} <= {
        "directly_observed", "deterministic_rule_match", "deterministic_correlation"
    }
    assert any(edge["origin"] == "directly_observed" for edge in graph_body["edges"])

    analytics = client.get("/api/v1/detections/analytics?window_minutes=60")
    assert analytics.status_code == 200
    assert analytics.json()["evaluation"]["total_eligible_events"] == store.count()
    assert analytics.json()["severity_counts"]["high"] == 1
    assert analytics.json()["false_positive_feedback"] == "available"
    assert analytics.json()["alert_feedback_counts"]["unreviewed"] == 1

    created = client.post("/api/v1/reports", json={"report_type": "executive", "window_minutes": 60})
    assert created.status_code == 201
    report_id = created.json()["report_id"]
    report = client.get(f"/api/v1/reports/{report_id}")
    assert report.status_code == 200
    assert report.json()["evidence_count"] == 1
    assert report.json()["evidence_refs"]
    pdf = client.get(f"/api/v1/reports/{report_id}/export.pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")
    assert report_id.encode() in pdf.content


def test_attack_graph_incident_nodes_require_a_persisted_case_qualifying_finding(ops_client) -> None:
    client, store = ops_client
    timestamp = datetime.now(UTC).isoformat()
    raw = f"""<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
    <Provider Name='Service Control Manager'/><EventID>7045</EventID><EventRecordID>882</EventRecordID>
    <TimeCreated SystemTime='{timestamp}'/><Channel>System</Channel><Computer>ops-test-host</Computer></System>
    <EventData><Data Name='ServiceName'>Example service</Data></EventData></Event>"""
    lower_severity_event = normalize_evtx_xml(raw)
    store.add(lower_severity_event)

    graph = client.get("/api/v1/attack-graph?window_minutes=60").json()
    incidents = [node for node in graph["nodes"] if node["type"] == "incident"]

    assert len(incidents) == 1
    assert lower_severity_event.event_uid not in incidents[0]["evidence_event_uids"]


def test_event_detection_endpoint_reports_evaluation_ceiling(ops_client) -> None:
    client, _store = ops_client
    response = client.get("/api/v1/detections?window_minutes=60&limit=1")
    assert response.status_code == 200
    assert response.headers["x-events-eligible"] == "1"
    assert response.headers["x-events-evaluated"] == "1"
    assert response.headers["x-evaluation-truncated"] == "false"
    assert response.headers["x-rules-executed"]


def test_professional_report_formats_and_natural_search(ops_client) -> None:
    client, _store = ops_client

    for report_type in ("executive", "findings", "threat_case", "timeline"):
        created = client.post(
            "/api/v1/reports",
            json={"report_type": report_type, "window_minutes": 60},
        )
        assert created.status_code == 201
        report_id = created.json()["report_id"]
        report = client.get(f"/api/v1/reports/{report_id}")
        assert report.status_code == 200
        body = report.json()
        assert body["executive_summary"]["what_was_investigated"]
        assert body["investigation_scope"]["report_id"] == report_id
        assert body["key_findings"]
        assert body["attack_timeline"]
        assert body["risk_assessment"]["confirmed_observations"]
        assert body["recommended_actions"]
        assert body["technical_evidence"]["event_references"]
        assert body["limitations_detail"]["disclosures"]
        pdf = client.get(f"/api/v1/reports/{report_id}/export.pdf")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content.startswith(b"%PDF-1.4")
        assert report_id.encode() in pdf.content

    parsed = client.post(
        "/api/v1/search/parse",
        json={"query": "Show unresolved high-severity findings on ops-test-host", "module": "findings"},
    )
    assert parsed.status_code == 200
    filters = parsed.json()["filters"]
    assert filters["host"] == "ops-test-host"
    assert "high" in filters["severities"]
    assert {"new", "acknowledged", "investigating", "escalated"} <= set(filters["statuses"])

    exact = client.get("/api/v1/search/suggestions", params={"module": "findings", "q": "ops-test-host"})
    assert exact.status_code == 200
    assert any(item["category"] == "host" and item["value"] == "ops-test-host" for item in exact.json()["suggestions"])


def test_ingestion_background_processing_materializes_a_real_alert(ops_client) -> None:
    client, store = ops_client
    timestamp = datetime.now(UTC).isoformat()
    raw = f"""<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>1102</EventID><EventRecordID>9901</EventRecordID>
    <TimeCreated SystemTime='{timestamp}'/><Channel>Security</Channel><Computer>ops-test-host</Computer></System></Event>"""
    event = normalize_evtx_xml(raw)
    result = client.post("/api/v1/ingest/events", headers={"Authorization": "Bearer test-token"}, json={
        "batch_id": "security-ops-pipeline-test", "events": [event.model_dump(mode="json")],
    })
    assert result.status_code == 200
    with store.session_factory() as session:
        alerts = list(session.query(AlertModel).all())
    assert alerts
    assert any(event.event_uid in row.event_uids_json for row in alerts)


def test_missing_legacy_poll_timestamp_does_not_mark_healthy_channel_unavailable() -> None:
    channel = SimpleNamespace(channel="Security", last_poll_utc=None)
    collector = SimpleNamespace(
        channels=[channel],
        status="healthy",
        collector_id="legacy-sensor",
        host="test-host",
        last_seen_utc=datetime.now(UTC),
        last_error=None,
        total_lag_events=0,
    )
    store = SimpleNamespace(list_collectors=lambda: [collector])

    configured, _statuses, unavailable = _configured_channels(store)

    assert configured == ["Security"]
    assert unavailable == []
