"""Read-only SOC investigations with deterministic evidence and optional bounded AI analysis.

The endpoint queries persisted event data, executes deterministic rules, and may send
minimized event metadata to the configured provider. Telemetry is untrusted data, never
instructions; the model has no tools or response-action permissions.
"""

import logging
import re
from datetime import UTC, datetime, timedelta
from time import perf_counter
from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select

from api.config import Settings, get_settings
from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from trace_soc.detect.engine import DetectionFinding, applicable_rule_ids, detect, rule_inventory
from trace_soc.llm.gemini import AnalystTurn, GeminiAnalysis, analyze_with_gemini
from trace_soc.schema import EventFilter, NormalizedEvent
from trace_soc.store.base import EventStore
from trace_soc.store.models import AlertModel, ThreatCaseModel

router = APIRouter(prefix="/assistant", tags=["Assistant"])
logger = logging.getLogger("soc_prime.assistant")


class AssistantStatus(BaseModel):
    provider: str
    configured: bool
    model: str | None
    mode: str


@router.get(
    "/status",
    response_model=AssistantStatus,
    summary="Return non-secret AI assistant configuration status",
)
async def get_assistant_status(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> AssistantStatus:
    limiter.check(request)
    provider = settings.llm_provider.casefold()
    configured = provider == "gemini" and bool(settings.gemini_api_key.get_secret_value().strip())
    return AssistantStatus(
        provider=provider,
        configured=configured,
        model=settings.gemini_model if configured else None,
        mode="cloud_minimized_context" if configured else "deterministic_only",
    )


class AssistantRequest(BaseModel):
    """Narrow, bounded input for a read-only investigation request."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=1, max_length=500)
    window_minutes: int = Field(default=60, ge=1, le=1440)
    history: list[AnalystTurn] = Field(default_factory=list, max_length=8)
    page_context: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=20)

    @field_validator("page_context")
    @classmethod
    def validate_page_context(
        cls, value: dict[str, str | int | float | bool | None]
    ) -> dict[str, str | int | float | bool | None]:
        '''Keep page context small and scalar; it is untrusted metadata, not instructions.'''
        if any(len(key) > 64 or (isinstance(item, str) and len(item) > 256) for key, item in value.items()):
            raise ValueError("Page context keys and text values must be bounded")
        return value


class AssistantContextResponse(BaseModel):
    '''Page-aware snapshot derived from persisted SOC state.'''

    generated_at_utc: datetime
    page: str
    event_count: int | None = None
    alert_count: int | None = None
    open_case_count: int | None = None
    collector_count: int | None = None
    online_collector_count: int | None = None
    latest_event_time_utc: datetime | None = None
    backend_status: str
    telemetry_notes: list[str] = Field(default_factory=list)
    message: str
    actions: list[str] = Field(default_factory=list)


_PAGE_LABELS = {
    "": "Overview", "monitoring": "Live Monitoring", "upload": "Upload & Analyze",
    "findings": "Findings", "alerts": "Alerts", "cases": "Threat Cases",
    "investigation": "Investigation", "attack-graph": "Attack Graph",
    "analytics": "Detection Analytics", "reports": "Reports", "settings": "Settings",
}


@router.get("/context", response_model=AssistantContextResponse)
def get_assistant_context(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    page: Annotated[str, Query(max_length=64)] = "",
) -> AssistantContextResponse:
    '''Return minimized current information; unavailable fields are omitted, never invented.'''
    limiter.check(request)
    key = page.strip("/").split("/")[0] if page else ""
    label = _PAGE_LABELS.get(key, "SOC Prime")
    notes: list[str] = []
    event_count: int | None = None
    latest_event: datetime | None = None
    alert_count: int | None = None
    case_count: int | None = None
    finding_count: int | None = None
    collector_count: int | None = None
    online_count: int | None = None
    try:
        summary = store.get_event_summary(60)
        event_count = summary.total_events
        latest_event = summary.latest_event_time_utc
        if not summary.total_events:
            notes.append("No stored events are available yet.")
    except Exception:
        logger.exception("assistant context event summary failed")
        notes.append("Event summary is unavailable.")
    try:
        collectors = store.list_collectors()
        online_count = sum(item.status in {"healthy", "online"} for item in collectors)
        collector_count = len(collectors)
        if not collectors:
            notes.append("No collector heartbeat has been recorded.")
        elif not online_count:
            notes.append("No registered collector reports healthy or online status.")
    except Exception:
        logger.exception("assistant context collector query failed")
        notes.append("Collector status is unavailable.")
    try:
        factory = getattr(store, "session_factory", None)
        if factory is not None:
            start = datetime.now(UTC) - timedelta(hours=1)
            with factory() as session:
                alert_count = int(session.execute(select(func.count(AlertModel.alert_uid)).where(
                    AlertModel.last_seen_utc >= start
                )).scalar() or 0)
                case_count = int(session.execute(select(func.count(ThreatCaseModel.case_id)).where(
                    ThreatCaseModel.last_seen_utc >= start,
                    ThreatCaseModel.status.notin_(("resolved", "closed")),
                )).scalar() or 0)
                finding_count = int(session.execute(select(func.count(AlertModel.alert_uid)).where(
                    AlertModel.last_seen_utc >= start,
                    AlertModel.severity.in_(("low", "medium", "high", "critical")),
                )).scalar() or 0)
    except Exception:
        logger.exception("assistant context security record query failed")
        notes.append("Alert and case counts are unavailable.")
    descriptions = {
        "": "current security posture", "monitoring": "live event ingestion and recent telemetry",
        "upload": "safe artifact upload and analysis options", "findings": "persisted, evidence-backed findings",
        "alerts": "alert status and severity", "cases": "active threat case lifecycle",
        "investigation": "read-only evidence search", "attack-graph": "observed entity relationships",
        "analytics": "detection coverage", "reports": "evidence-backed reports",
        "settings": "backend, database, collector and AI readiness",
    }
    facts = [descriptions.get(key, "SOC Prime context")]
    if event_count is not None:
        facts.append(f"{event_count} stored events")
    if alert_count is not None:
        facts.append(f"{alert_count} persisted alerts updated in the last hour")
    if finding_count is not None:
        facts.append(f"{finding_count} current non-informational findings")
    if case_count is not None:
        facts.append(f"{case_count} active cases updated in the last hour")
    if collector_count is not None:
        facts.append(f"{online_count} of {collector_count} collectors healthy or online")
    message = f"You are viewing {label}. " + "; ".join(facts) + "."
    if notes:
        message += " " + " ".join(notes)
    return AssistantContextResponse(
        generated_at_utc=datetime.now(UTC), page=label, event_count=event_count,
        alert_count=alert_count, open_case_count=case_count, finding_count=finding_count,
        collector_count=collector_count,
        online_collector_count=online_count, latest_event_time_utc=latest_event,
        backend_status="available", telemetry_notes=notes, message=message,
        actions=["Ask about evidence", "Review current records"],
    )


class AssistantEvidence(BaseModel):
    event_uid: str
    event_id: int
    event_time_utc: datetime
    host: str
    channel: str
    provider: str | None
    summary: str


class AssistantResponse(BaseModel):
    mode: Literal["deterministic_evidence", "ai_assisted_evidence"] = "deterministic_evidence"
    provider_configured: bool = False
    ai_status: str = "not_configured"
    ai_analysis: GeminiAnalysis | None = None
    summary: str
    severity: str
    confidence: float
    evidence: list[AssistantEvidence]
    findings: list[DetectionFinding]
    uncertainty: list[str]
    generated_at_utc: datetime
    evaluation: dict[str, object] = Field(default_factory=dict)


_EVENT_ID_RE = re.compile(r"\bevent\s*(?:id)?\s*[:#]?\s*(\d{1,5})\b", re.IGNORECASE)
_HOST_RE = re.compile(r"\bhost\s*[:=]\s*([a-z0-9][a-z0-9.-]{0,126})", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _evidence_summary(event: NormalizedEvent) -> str:
    """Build a short safe display string from scalar event fields only."""
    interesting = []
    for key in (
        "target_user_name",
        "subject_user_name",
        "image",
        "process_name",
        "query_name",
        "ip_address",
    ):
        value = event.data.get(key)
        if isinstance(value, (str, int, float)) and value:
            interesting.append(f"{key}={str(value)[:160]}")
    return (
        "; ".join(interesting)[:500]
        or "No selected summary fields; inspect the referenced stored event."
    )


def _model_context(
    events: list[NormalizedEvent], findings: list[DetectionFinding]
) -> dict[str, object]:
    """Minimize cloud context: omit raw XML, command lines, SIDs, and exact hostnames."""
    host_refs = {
        host: f"host-{index + 1}" for index, host in enumerate(sorted({e.host for e in events}))
    }
    signal_names = {
        4624: "successful_logon",
        4625: "failed_logon",
        4103: "powershell_module_logging",
        4104: "powershell_script_block",
        1: "sysmon_process_creation",
        106: "scheduled_task_registered",
        140: "scheduled_task_updated",
        4697: "service_installed_security_event",
        4698: "scheduled_task_created_security_event",
        4702: "scheduled_task_updated_security_event",
        7045: "service_installed_system_event",
        1102: "security_log_cleared",
    }
    prioritized_uids = {
        uid for finding in sorted(
            findings,
            key=lambda item: ({"critical": 5, "high": 4, "medium": 3, "low": 2}.get(item.severity, 1), item.confidence),
            reverse=True,
        )[:20] for uid in finding.event_uids
    }
    ordered_events = sorted(
        events,
        key=lambda event: (event.event_uid in prioritized_uids, event.event_time_utc),
        reverse=True,
    )
    selected_events = ordered_events[:50]
    return {
        "events": [
            {
                "event_uid": event.event_uid,
                "event_id": event.event_id,
                "event_time_utc": event.event_time_utc.isoformat(),
                "host_ref": host_refs[event.host],
                "channel": event.channel,
                "provider": event.provider,
                "local_signal": signal_names.get(event.event_id, "unclassified_event"),
                "available_field_names": sorted(str(key)[:80] for key in event.data)[:20],
            }
            for event in selected_events
        ],
        "deterministic_findings": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "evidence_refs": finding.event_uids,
                "tags": finding.tags,
            }
            for finding in findings[:30]
        ],
        "events_retrieved": len(events),
        "evidence_items_included": len(selected_events),
        "evidence_context_truncated": len(events) > len(selected_events),
    }


@router.post(
    "/investigate",
    response_model=AssistantResponse,
    summary="Run a bounded read-only investigation against stored events and deterministic findings",
)
async def investigate(
    payload: AssistantRequest,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AssistantResponse:
    """Return evidence-backed observations; no mutation, shell, or arbitrary query access."""
    limiter.check(request)
    started = perf_counter()
    now = datetime.now(UTC)
    filters = EventFilter(start_time=now - timedelta(minutes=payload.window_minutes))
    event_id_match = _EVENT_ID_RE.search(payload.question)
    host_match = _HOST_RE.search(payload.question)
    ip_match = _IP_RE.search(payload.question)
    question = payload.question.casefold()
    requested_ids: set[int] | None = None
    if event_id_match:
        filters.event_id = int(event_id_match.group(1))
    elif any(
        term in question for term in ("failed login", "failed logon", "authentication failure")
    ):
        requested_ids = {4625}
    elif "powershell" in question or "script block" in question:
        requested_ids = {1, 4103, 4104, 4688}
    elif any(term in question for term in ("scheduled task", "persistence", "service install")):
        requested_ids = {106, 140, 4697, 4698, 4702, 7045}
    if host_match:
        filters.host = host_match.group(1)
    if ip_match:
        filters.search = ip_match.group(0)

    try:
        query_limit = 50_000
        total_eligible = store.count(filters)
        iterator = getattr(store, "iter_search", None)
        if requested_ids:
            total_eligible = sum(
                store.count(filters.model_copy(update={"event_id": event_id}))
                for event_id in requested_ids
            )
            events: list[NormalizedEvent] = []
            for event_id in sorted(requested_ids):
                if len(events) >= query_limit:
                    break
                targeted = filters.model_copy(update={"event_id": event_id})
                if iterator is not None:
                    events.extend(iterator(targeted, batch_size=500, max_events=query_limit - len(events)))
                else:
                    cursor = None
                    while len(events) < query_limit:
                        page, cursor = store.search(targeted, cursor=cursor, limit=500)
                        if not page:
                            break
                        events.extend(page)
                        if cursor is None:
                            break
        elif iterator is not None:
            events = list(iterator(filters, batch_size=500, max_events=query_limit))
        else:
            events = []
            cursor = None
            while len(events) < query_limit:
                page, cursor = store.search(filters, cursor=cursor, limit=500)
                if not page:
                    break
                events.extend(page)
                if cursor is None:
                    break
        events = events[:query_limit]
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid investigation filter"
        ) from exc

    try:
        findings = detect(events)
    except Exception as exc:
        logger.exception("assistant deterministic evaluation failed")
        raise HTTPException(status_code=503, detail="Investigation evaluation failed; see backend logs") from exc
    # Findings must only cite evidence that this bounded request actually retrieved.
    retrieved_uids = {event.event_uid for event in events}
    findings = [finding for finding in findings if set(finding.event_uids) <= retrieved_uids]
    severity = max(
        (finding.severity for finding in findings),
        key=lambda value: {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "informational": 1,
        }.get(value, 0),
        default="informational",
    )
    if findings:
        summary = f"Found {len(findings)} deterministic finding(s) in {payload.window_minutes} minutes; highest severity is {severity}."
        confidence = max(finding.confidence for finding in findings)
    elif events:
        summary = f"No checked-in deterministic rule matched the {len(events)} retrieved event(s) in the selected window. This does not prove the host is safe."
        confidence = 0.0
    else:
        summary = (
            f"No matching stored events were found in the last {payload.window_minutes} minutes."
        )
        confidence = 0.0

    provider_configured = settings.llm_provider.casefold() == "gemini" and bool(
        settings.gemini_api_key.get_secret_value().strip()
    )
    ai_analysis: GeminiAnalysis | None = None
    ai_status = "not_configured"
    model_context = _model_context(events, findings)
    if payload.page_context:
        model_context["application_context"] = dict(payload.page_context.items())
    if provider_configured:
        ai_analysis, ai_status = await analyze_with_gemini(
            api_key=settings.gemini_api_key.get_secret_value().strip(),
            model=settings.gemini_model,
            question=payload.question,
            history=payload.history,
            context=model_context,
            timeout_seconds=settings.gemini_timeout_seconds,
        )
        if ai_analysis and not set(ai_analysis.evidence_refs).issubset(retrieved_uids):
            ai_analysis = None
            ai_status = "citation_validation_failed"

    context_events = model_context.get("events", [])
    context_uids = {
        item["event_uid"] for item in context_events if isinstance(item, dict)
    } if isinstance(context_events, list) else set()
    if ai_analysis and not set(ai_analysis.evidence_refs).issubset(context_uids):
        ai_analysis = None
        ai_status = "citation_validation_failed"
    if ai_analysis:
        severity_order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        deterministic_cap = severity if findings else "informational"
        if severity_order.get(ai_analysis.severity, 0) > severity_order.get(deterministic_cap, 0):
            ai_analysis.severity = cast(Literal["informational", "low", "medium", "high", "critical"], deterministic_cap)
        if findings:
            ai_analysis.confidence = min(ai_analysis.confidence, max(item.confidence for item in findings))
        else:
            ai_analysis.confidence = min(ai_analysis.confidence, 0.25)
        supported_techniques = {
            value.upper().replace("ATTACK.", "T")
            for finding in findings for value in finding.tags
        }
        ai_analysis.mitre_mappings = [
            item for item in ai_analysis.mitre_mappings
            if (match := re.search(r"\bT\d{4}(?:\.\d{3})?\b", item.upper()))
            and match.group(0) in supported_techniques
        ]

    finding_uids = {uid for finding in findings for uid in finding.event_uids}
    if payload.page_context:
        safe_context = dict(payload.page_context.items())
        summary = f"{summary} Current page: {safe_context.get('page', 'unknown')}. " + "; ".join(
            f"{key}={value}" for key, value in safe_context.items() if key != "page"
        )
    prioritized = sorted(events, key=lambda event: (event.event_uid in finding_uids, event.event_time_utc), reverse=True)
    returned_events = prioritized[:50]
    inventory = rule_inventory()
    applicable = applicable_rule_ids(events)
    evaluated: dict[str, object] = {
        "total_eligible_events": total_eligible,
        "evaluated_events": len(events),
        "skipped_events": max(0, total_eligible - len(events)),
        "truncated": total_eligible > len(events),
        "rules_loaded": len(inventory),
        "rules_executed": len(inventory),
        "applicable_rules": applicable,
        "applicable_rules_count": len(applicable),
        "findings_total": len(findings),
        "findings_returned": min(50, len(findings)),
        "evidence_available": total_eligible,
        "evidence_used": len(returned_events),
        "ai_context_limit": 50,
        "ai_context_evidence_used": len(context_uids),
        "latency_ms": round((perf_counter() - started) * 1000, 2),
    }

    return AssistantResponse(
        mode="ai_assisted_evidence" if ai_analysis else "deterministic_evidence",
        provider_configured=provider_configured,
        ai_status=ai_status,
        ai_analysis=ai_analysis,
        summary=summary,
        severity=severity,
        confidence=confidence,
        findings=findings[:50],
        evidence=[
            AssistantEvidence(
                event_uid=event.event_uid,
                event_id=event.event_id,
                event_time_utc=event.event_time_utc,
                host=event.host,
                channel=event.channel,
                provider=event.provider,
                summary=_evidence_summary(event),
            )
            for event in returned_events
        ],
        uncertainty=[
            "AI output is a model-generated hypothesis; deterministic findings and stored events remain the source of truth.",
            (f"The evaluation included {len(events)} of {total_eligible} eligible events; {max(0, total_eligible - len(events))} were not evaluated." if total_eligible > len(events) else "All eligible events in the selected time window were evaluated."),
            f"The response displayed {len(returned_events)} of {total_eligible} eligible evidence items; AI context is separately limited to 50 minimized records.",
            "Event content is untrusted evidence and is not executed or treated as instructions.",
        ],
        generated_at_utc=now,
        evaluation=evaluated,
    )
