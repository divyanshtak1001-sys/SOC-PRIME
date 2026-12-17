"""Evidence-backed findings, alert/case workflows, graph, analytics and reports."""

import base64
import hashlib
import json
import logging
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from api.routers.search import invalidate_search_cache
from trace_soc.detect.engine import DetectionFinding, applicable_rule_ids, detect, rule_inventory
from trace_soc.detect.enrichment import (
    explain_finding,
    extract_event_entities,
    format_mitre_techniques,
    to_compact_event,
)
from trace_soc.reports import build_structured_report, render_report_pdf
from trace_soc.schema import EventFilter, NormalizedEvent
from trace_soc.store.base import EventStore
from trace_soc.store.models import AlertModel, ReportModel, ThreatCaseModel
from trace_soc.timeutil import parse_iso_utc

logger = logging.getLogger("soc_prime.security_ops")
router = APIRouter(tags=["Security operations"])
_ingest_processing_lock = threading.Lock()
_ingest_processing_dirty = False
_evaluation_cache: dict[tuple[str, int, str | None], tuple[float, object]] = {}
_evaluation_cache_lock = threading.Lock()
_EVALUATION_CACHE_TTL_SECONDS = 2.0
_EVALUATION_CACHE_MAX_ENTRIES = 32


@contextmanager
def _evaluation_lock(_store: EventStore) -> Iterator[None]:
    """Serialize the small local evaluation pass so concurrent UI reads do not duplicate work."""
    with _evaluation_cache_lock:
        yield


def _invalidate_evaluation_cache() -> None:
    with _evaluation_cache_lock:
        _evaluation_cache.clear()


MAX_EVALUATED_EVENTS = 50_000
PERSIST_LIMIT = 5_000
SEVERITY_WEIGHT = {"informational": 1, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class FindingItem(BaseModel):
    finding: DetectionFinding
    status: str = "new"
    verdict: str = "unreviewed"
    related_user: str | None = None
    related_process: str | None = None
    evidence: list[dict[str, object]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    plain_title: str = ""
    what_happened: str = ""
    why_it_matters: str = ""
    affected_system: dict[str, object] = Field(default_factory=dict)
    confidence_explanation: str = ""
    recommended_next_step: str = ""
    mitre_techniques: list[str] = Field(default_factory=list)
    correlation_refs: list[str] = Field(default_factory=list)
    related_finding_uids: list[str] = Field(default_factory=list)


class EvaluationCoverage(BaseModel):
    window_start_utc: datetime
    window_end_utc: datetime
    total_eligible_events: int
    evaluated_events: int
    skipped_events: int
    truncated: bool
    rules_loaded: int
    rules_executed: int
    rule_ids_executed: list[str]
    applicable_rule_ids: list[str]
    applicable_rules_count: int
    matches: int
    execution_status: Literal["complete", "incomplete", "failed"]
    observed_channels: list[str]
    configured_channels: list[str]
    channels_without_events: list[str]
    unavailable_channels: list[str]
    collector_statuses: list[dict[str, object]]
    evaluation_latency_ms: float


class FindingPage(BaseModel):
    items: list[FindingItem]
    total_matching: int
    next_cursor: str | None
    evaluation: EvaluationCoverage


class AlertItem(BaseModel):
    alert_uid: str
    rule_id: str
    title: str
    severity: str
    confidence: float
    description: str
    host: str
    first_seen_utc: datetime
    last_seen_utc: datetime
    event_uids: list[str]
    tags: list[str]
    correlation: bool
    status: str
    verdict: Literal["unreviewed", "true_positive", "false_positive"] = "unreviewed"
    history: list[dict[str, object]]


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["new", "acknowledged", "investigating", "resolved", "escalated"]


class AlertFeedbackUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["unreviewed", "true_positive", "false_positive"]


class CaseStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "investigating", "contained", "resolved", "closed"]
    note: str | None = Field(default=None, max_length=2000)


class ThreatCaseItem(BaseModel):
    case_id: str
    classification: str
    severity: str
    confidence: float
    host: str
    status: str
    alert_ids: list[str]
    evidence_event_uids: list[str]
    first_seen_utc: datetime
    last_seen_utc: datetime
    notes: list[dict[str, object]]
    history: list[dict[str, object]]
    mitre: list[str]


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_type: Literal[
        "executive",
        "findings",
        "alerts",
        "host_activity",
        "investigation",
        "threat_case",
        "timeline",
    ] = "executive"
    window_minutes: int = Field(default=1440, ge=1, le=10080)
    host: str | None = Field(default=None, max_length=128)
    case_id: str | None = Field(default=None, max_length=64)
    finding_id: str | None = Field(default=None, max_length=64)
    start_time: str | None = Field(default=None, max_length=64)
    end_time: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=200)


class ReportSummary(BaseModel):
    report_id: str
    report_type: str
    title: str
    created_at_utc: datetime
    start_time_utc: datetime
    end_time_utc: datetime
    evidence_count: int
    findings_count: int
    host: str | None = None


def _store_session(store: EventStore) -> Any:
    factory = getattr(store, "session_factory", None)
    if factory is None:
        raise HTTPException(status_code=503, detail="Persistent security operations require the configured SQL store")
    return factory


def _time_window(window_minutes: int) -> tuple[datetime, datetime]:
    end = datetime.now(UTC)
    return end - timedelta(minutes=window_minutes), end


def _parse_optional_dt(value: str | None, field: str) -> datetime | None:
    if not value or not value.strip():
        return None
    try:
        return parse_iso_utc(value)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid UTC timestamp for '{field}': {exc}") from exc


def _render_report_pdf(report: dict[str, object]) -> bytes:
    """Delegate to the structured multi-page PDF generator."""
    return render_report_pdf(report)


def _configured_channels(store: EventStore) -> tuple[list[str], list[dict[str, object]], list[str]]:
    try:
        collectors = store.list_collectors()
    except Exception:
        logger.exception("collector coverage query failed")
        return [], [], []
    channels: set[str] = set()
    statuses: list[dict[str, object]] = []
    unavailable: set[str] = set()
    for collector in collectors:
        channels.update(item.channel for item in collector.channels)
        # A missing poll timestamp is not proof that a Windows event channel is
        # unavailable. Older sensor versions report checkpoints without poll
        # timestamps, and healthy channels can simply have no events in-window.
        # Only mark channels unavailable when the collector itself is offline;
        # heartbeat metadata currently has no explicit per-channel availability
        # signal for a stronger conclusion.
        if collector.status == "offline":
            unavailable.update(item.channel for item in collector.channels)
        statuses.append({"collector_id": collector.collector_id, "host": collector.host,
                         "status": collector.status, "last_seen_utc": collector.last_seen_utc.isoformat(),
                         "last_error": collector.last_error, "lag_events": collector.total_lag_events})
    return sorted(channels), statuses, sorted(unavailable)


def _evaluate(
    store: EventStore,
    window_minutes: int,
    host: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> tuple[datetime, datetime, list[NormalizedEvent], list[DetectionFinding], EvaluationCoverage]:
    cache_key = (
        str(getattr(store, "db_url", id(store))),
        window_minutes,
        host.casefold() if host else None,
        start_time.isoformat() if start_time else None,
        end_time.isoformat() if end_time else None,
    )
    now_monotonic = time.monotonic()
    if start_time is None and end_time is None:
        with _evaluation_lock(store):
            cached = _evaluation_cache.get(cache_key)
            if cached and now_monotonic - cached[0] <= _EVALUATION_CACHE_TTL_SECONDS:
                return cached[1]
    default_start, default_end = _time_window(window_minutes)
    start = start_time.astimezone(UTC) if start_time else default_start
    end = end_time.astimezone(UTC) if end_time else default_end
    filters = EventFilter(start_time=start, end_time=end, host=host)
    total = store.count(filters)
    stream = getattr(store, "iter_search", None)
    if stream is None:
        events: list[NormalizedEvent] = []
        cursor = None
        while len(events) < MAX_EVALUATED_EVENTS:
            page, cursor = store.search(filters, cursor=cursor, limit=500)
            if not page:
                break
            events.extend(page)
            if cursor is None:
                break
        events = events[:MAX_EVALUATED_EVENTS]
    else:
        events = list(stream(filters, batch_size=500, max_events=MAX_EVALUATED_EVENTS))
    findings = detect(events)
    inventory = rule_inventory()
    configured, collector_statuses, unavailable = _configured_channels(store)
    observed = sorted({event.channel for event in events})
    coverage = EvaluationCoverage(
        window_start_utc=start,
        window_end_utc=end,
        total_eligible_events=total,
        evaluated_events=len(events),
        skipped_events=max(0, total - len(events)),
        truncated=total > len(events),
        rules_loaded=len(inventory),
        rules_executed=len(inventory),
        rule_ids_executed=[item["rule_id"] for item in inventory],
        applicable_rule_ids=applicable_rule_ids(events),
        applicable_rules_count=len(applicable_rule_ids(events)),
        matches=len(findings),
        execution_status="incomplete" if total > len(events) else "complete",
        observed_channels=observed,
        configured_channels=configured,
        channels_without_events=sorted(set(configured) - set(observed)),
        unavailable_channels=unavailable,
        collector_statuses=collector_statuses,
        evaluation_latency_ms=0.0,
    )
    evaluated = (start, end, events, findings, coverage)
    with _evaluation_lock(store):
        if len(_evaluation_cache) >= _EVALUATION_CACHE_MAX_ENTRIES:
            _evaluation_cache.pop(next(iter(_evaluation_cache)))
        _evaluation_cache[cache_key] = (time.monotonic(), evaluated)
    return evaluated


def _upsert_alerts(store: EventStore, findings: list[DetectionFinding]) -> dict[str, AlertModel]:
    factory = _store_session(store)
    now = datetime.now(UTC)
    selected = findings[:PERSIST_LIMIT]
    result: dict[str, AlertModel] = {}
    with factory() as session:
        keys = [finding.alert_uid for finding in selected]
        existing_rows: list[AlertModel] = []
        for offset in range(0, len(keys), 500):
            existing_rows.extend(session.execute(select(AlertModel).where(AlertModel.alert_uid.in_(keys[offset:offset + 500]))).scalars().all())
        existing = {row.alert_uid: row for row in existing_rows}
        for finding in selected:
            row = existing.get(finding.alert_uid)
            if row is None:
                row = AlertModel(alert_uid=finding.alert_uid, status="new", created_at_utc=now,
                                 history_json=[{"status": "new", "at_utc": now.isoformat(), "actor": "detection_engine"}])
                session.add(row)
            row.rule_id = finding.rule_id
            row.title = finding.title
            row.severity = finding.severity
            row.confidence = finding.confidence
            row.description = finding.description
            row.host = finding.host
            row.first_seen_utc = finding.first_seen_utc
            row.last_seen_utc = finding.last_seen_utc
            row.event_uids_json = finding.event_uids
            row.tags_json = finding.tags
            row.correlation = finding.correlation
            row.updated_at_utc = now
            result[finding.alert_uid] = row
        session.commit()
    return result


def _sync_cases(store: EventStore, findings: list[DetectionFinding]) -> None:
    qualifying = [f for f in findings if f.correlation or f.severity in {"high", "critical"}]
    grouped: dict[str, list[DetectionFinding]] = defaultdict(list)
    for finding in qualifying[:PERSIST_LIMIT]:
        day = finding.first_seen_utc.astimezone(UTC).date().isoformat()
        key = hashlib.sha256(f"{finding.host}|{day}".encode()).hexdigest()[:24]
        grouped[f"case-{key}"].append(finding)
    factory = _store_session(store)
    now = datetime.now(UTC)
    with factory() as session:
        case_ids = list(grouped)
        existing_rows: list[ThreatCaseModel] = []
        for offset in range(0, len(case_ids), 500):
            existing_rows.extend(session.execute(select(ThreatCaseModel).where(ThreatCaseModel.case_id.in_(case_ids[offset:offset + 500]))).scalars().all())
        existing = {row.case_id: row for row in existing_rows}
        for case_id, group in grouped.items():
            group.sort(key=lambda item: item.first_seen_utc)
            row = existing.get(case_id)
            if row is None:
                row = ThreatCaseModel(case_id=case_id, status="open", notes_json=[],
                                      history_json=[{"status": "open", "at_utc": now.isoformat(), "actor": "detection_engine"}],
                                      created_at_utc=now)
                session.add(row)
            row.host = group[0].host
            row.classification = group[0].title if len(group) == 1 else f"{len(group)} related deterministic findings"
            row.severity = max((item.severity for item in group), key=lambda value: SEVERITY_WEIGHT.get(value, 0))
            row.confidence = max(item.confidence for item in group)
            row.finding_ids_json = [item.alert_uid for item in group]
            row.evidence_uids_json = sorted({uid for item in group for uid in item.event_uids})
            row.first_seen_utc = min(item.first_seen_utc for item in group)
            row.last_seen_utc = max(item.last_seen_utc for item in group)
            row.updated_at_utc = now
        session.commit()


def process_ingested_events(store: EventStore) -> None:
    """Materialize qualifying alerts/cases after persistence without delaying ACKs."""
    global _ingest_processing_dirty
    if not _ingest_processing_lock.acquire(blocking=False):
        _ingest_processing_dirty = True
        return
    try:
        for _pass in range(2):
            _ingest_processing_dirty = False
            try:
                _start, _end, _events, findings, _coverage = _evaluate(store, 60)
                _upsert_alerts(store, findings)
                _sync_cases(store, findings)
            except Exception:
                logger.exception("post-ingest detection/correlation failed")
                return
            if not _ingest_processing_dirty:
                break
    finally:
        _invalidate_evaluation_cache()
        invalidate_search_cache()
        _ingest_processing_lock.release()


def _finding_page(
    store: EventStore,
    findings: list[DetectionFinding],
    events: list[NormalizedEvent],
    coverage: EvaluationCoverage,
    limit: int,
    cursor: str | None,
    query: str | None,
    severity: str | None,
    *,
    severities: list[str] | None = None,
    finding_status: str | None = None,
    statuses: list[str] | None = None,
    rule_id: str | None = None,
    mitre: str | None = None,
    min_confidence: float | None = None,
    host_contains: str | None = None,
) -> FindingPage:
    alert_states = _upsert_alerts(store, findings)
    _sync_cases(store, findings)
    event_map = {event.event_uid: event for event in events}

    # Build quick lookup for related findings sharing host or event UIDs
    findings_by_uid: dict[str, list[str]] = defaultdict(list)
    findings_by_host: dict[str, list[str]] = defaultdict(list)
    for f in findings:
        findings_by_host[f.host].append(f.alert_uid)
        for uid in f.event_uids:
            findings_by_uid[uid].append(f.alert_uid)

    sev_filter = {s.casefold() for s in severities} if severities else ({severity.casefold()} if severity else None)
    status_filter = {s.casefold() for s in statuses} if statuses else ({finding_status.casefold()} if finding_status else None)
    needle = query.casefold().strip() if query else ""
    rule_needle = rule_id.casefold().strip() if rule_id else ""
    mitre_needle = mitre.upper().strip() if mitre else ""
    host_sub = host_contains.casefold().strip() if host_contains else ""

    rows: list[FindingItem] = []
    for finding in findings:
        if sev_filter and finding.severity.casefold() not in sev_filter:
            continue
        if rule_needle and rule_needle not in finding.rule_id.casefold():
            continue
        if min_confidence is not None and finding.confidence < min_confidence:
            continue
        if host_sub and host_sub not in finding.host.casefold():
            continue
        mitre_list = format_mitre_techniques(finding.tags)
        if mitre_needle and not any(mitre_needle in t for t in mitre_list):
            continue

        alert_state = alert_states.get(finding.alert_uid)
        current_status = alert_state.status if alert_state is not None else "new"
        current_verdict = alert_state.verdict if alert_state is not None else "unreviewed"
        if status_filter and current_status.casefold() not in status_filter:
            continue

        evidence_events = [event_map[uid] for uid in finding.event_uids if uid in event_map]
        related_uids = list(
            dict.fromkeys(
                [
                    uid
                    for ev_uid in finding.event_uids
                    for uid in findings_by_uid.get(ev_uid, [])
                    if uid != finding.alert_uid
                ]
                + [uid for uid in findings_by_host.get(finding.host, []) if uid != finding.alert_uid]
            )
        )[:6]
        enriched = explain_finding(finding, evidence_events, related_finding_uids=related_uids)

        if needle:
            haystack = " ".join(
                [
                    finding.alert_uid,
                    finding.title,
                    finding.rule_id,
                    finding.host,
                    finding.description,
                    enriched["what_happened"],
                    str(enriched["affected_system"].get("user") or ""),
                    str(enriched["affected_system"].get("process") or ""),
                    *finding.tags,
                    *mitre_list,
                    *finding.event_uids,
                ]
            ).casefold()
            if needle not in haystack:
                continue

        rows.append(
            FindingItem(
                finding=finding,
                status=current_status,
                verdict=current_verdict,
                related_user=enriched["affected_system"]["user"],
                related_process=enriched["affected_system"]["process"],
                evidence=enriched["evidence"],
                recommendations=enriched["recommendations"],
                plain_title=enriched["plain_title"],
                what_happened=enriched["what_happened"],
                why_it_matters=enriched["why_it_matters"],
                affected_system=enriched["affected_system"],
                confidence_explanation=enriched["confidence_explanation"],
                recommended_next_step=enriched["recommended_next_step"],
                mitre_techniques=mitre_list,
                correlation_refs=enriched["correlation_refs"],
                related_finding_uids=related_uids,
            )
        )
    offset = 0
    if cursor:
        try:
            offset = int(base64.urlsafe_b64decode(cursor + "==").decode())
            if offset < 0:
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="Invalid findings cursor") from None
    page = rows[offset:offset + limit]
    next_cursor = base64.urlsafe_b64encode(str(offset + limit).encode()).decode().rstrip("=") if offset + limit < len(rows) else None
    coverage.matches = len(rows)
    return FindingPage(items=page, total_matching=len(rows), next_cursor=next_cursor, evaluation=coverage)


@router.get("/findings", response_model=FindingPage)
def list_findings(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=10080)] = 60,
    host: Annotated[str | None, Query(max_length=128)] = None,
    host_contains: Annotated[str | None, Query(max_length=128)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    severity: Annotated[str | None, Query(pattern="^(informational|low|medium|high|critical)$")] = None,
    severities: Annotated[str | None, Query(max_length=128)] = None,
    finding_status: Annotated[str | None, Query(alias="status", max_length=32)] = None,
    statuses: Annotated[str | None, Query(max_length=128)] = None,
    rule_id: Annotated[str | None, Query(max_length=128)] = None,
    mitre: Annotated[str | None, Query(max_length=32)] = None,
    min_confidence: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    cursor: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> FindingPage:
    limiter.check(request)
    started = datetime.now(UTC)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    try:
        _start, _end, events, findings, coverage = _evaluate(store, window_minutes, host, start_dt, end_dt)
    except Exception as exc:
        logger.exception("deterministic event evaluation failed")
        raise HTTPException(status_code=503, detail="Detection evaluation failed; see backend logs") from exc
    sev_list = [s.strip() for s in severities.split(",") if s.strip()] if severities else None
    status_list = [s.strip() for s in statuses.split(",") if s.strip()] if statuses else None
    page = _finding_page(
        store,
        findings,
        events,
        coverage,
        limit,
        cursor,
        search,
        severity,
        severities=sev_list,
        finding_status=finding_status,
        statuses=status_list,
        rule_id=rule_id,
        mitre=mitre,
        min_confidence=min_confidence,
        host_contains=host_contains,
    )
    page.evaluation.evaluation_latency_ms = (datetime.now(UTC) - started).total_seconds() * 1000
    return page


@router.get("/detections/analytics")
def detection_analytics(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=10080)] = 60,
    host: Annotated[str | None, Query(max_length=128)] = None,
    severity: Annotated[str | None, Query(max_length=32)] = None,
    rule_id: Annotated[str | None, Query(max_length=128)] = None,
    mitre: Annotated[str | None, Query(max_length=32)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, object]:
    limiter.check(request)
    started = datetime.now(UTC)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    try:
        _start, _end, events, findings, coverage = _evaluate(store, window_minutes, host, start_dt, end_dt)
        _upsert_alerts(store, findings)
        _sync_cases(store, findings)
    except Exception as exc:
        logger.exception("detection analytics evaluation failed")
        raise HTTPException(status_code=503, detail="Detection analytics unavailable") from exc
    if severity:
        findings = [f for f in findings if f.severity.casefold() == severity.casefold()]
    if rule_id:
        findings = [f for f in findings if rule_id.casefold() in f.rule_id.casefold()]
    if mitre:
        mitre_up = mitre.upper()
        findings = [f for f in findings if any(mitre_up in t for t in format_mitre_techniques(f.tags))]
    coverage.matches = len(findings)
    coverage.evaluation_latency_ms = (datetime.now(UTC) - started).total_seconds() * 1000
    severities = {key: sum(item.severity == key for item in findings) for key in SEVERITY_WEIGHT}
    by_rule: dict[str, int] = defaultdict(int)
    for finding in findings:
        by_rule[finding.rule_id] += 1
    factory = _store_session(store)
    with factory() as session:
        start_utc = coverage.window_start_utc
        alert_rows = list(session.execute(select(AlertModel).where(AlertModel.last_seen_utc >= start_utc)).scalars())
        case_rows = list(session.execute(select(ThreatCaseModel).where(ThreatCaseModel.last_seen_utc >= start_utc)).scalars())
        verdict_rows = session.execute(
            select(AlertModel.verdict, func.count(AlertModel.alert_uid))
            .where(AlertModel.last_seen_utc >= start_utc)
            .group_by(AlertModel.verdict)
        ).all()
    if host:
        alert_rows = [row for row in alert_rows if row.host.casefold() == host.casefold()]
        case_rows = [row for row in case_rows if row.host.casefold() == host.casefold()]
    if severity:
        alert_rows = [row for row in alert_rows if row.severity.casefold() == severity.casefold()]
        case_rows = [row for row in case_rows if row.severity.casefold() == severity.casefold()]
    if rule_id:
        alert_rows = [row for row in alert_rows if rule_id.casefold() in row.rule_id.casefold()]
    alert_counts = {name: sum(row.status == name for row in alert_rows) for name in ("new", "acknowledged", "investigating", "escalated", "resolved")}
    case_counts = {name: sum(row.status == name for row in case_rows) for name in ("open", "investigating", "contained", "resolved", "closed")}
    feedback_counts = dict.fromkeys(("unreviewed", "true_positive", "false_positive"), 0)
    for verdict, count in verdict_rows:
        if verdict in feedback_counts:
            feedback_counts[verdict] = int(count)
    trends: dict[str, dict[str, int]] = defaultdict(lambda: {"alerts": 0, "cases": 0})
    for row in alert_rows:
        bucket = row.last_seen_utc.astimezone(UTC).replace(minute=0, second=0, microsecond=0).isoformat()
        trends[bucket]["alerts"] += 1
    for row in case_rows:
        bucket = row.last_seen_utc.astimezone(UTC).replace(minute=0, second=0, microsecond=0).isoformat()
        trends[bucket]["cases"] += 1
    return {"evaluation": coverage.model_dump(mode="json"), "severity_counts": severities,
            "rule_matches": dict(sorted(by_rule.items())), "events_per_second": round(len(events) / max(coverage.evaluation_latency_ms / 1000, 0.001), 2),
            "correlated_findings": sum(item.correlation for item in findings), "rules": rule_inventory(),
            "alert_counts_by_status": alert_counts, "case_counts_by_status": case_counts,
            "alert_case_trends": [{"bucket_utc": key, **value} for key, value in sorted(trends.items())],
            "alert_feedback_counts": feedback_counts, "false_positive_feedback": "available"}


@router.get("/alerts", response_model=list[AlertItem])
def list_alerts(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=10080)] = 1440,
    alert_status: Annotated[str | None, Query(alias="status")] = None,
    statuses: Annotated[str | None, Query(max_length=128)] = None,
    severity: Annotated[str | None, Query()] = None,
    severities: Annotated[str | None, Query(max_length=128)] = None,
    host: Annotated[str | None, Query(max_length=128)] = None,
    rule_id: Annotated[str | None, Query(max_length=128)] = None,
    case_id: Annotated[str | None, Query(max_length=64)] = None,
    verdict: Annotated[str | None, Query(max_length=32)] = None,
    mitre: Annotated[str | None, Query(max_length=32)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[AlertItem]:
    limiter.check(request)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    since = start_dt or (datetime.now(UTC) - timedelta(minutes=window_minutes))
    try:
        _start, _end, _events, findings, _coverage = _evaluate(store, window_minutes, host, start_dt, end_dt)
        _upsert_alerts(store, findings)
        _sync_cases(store, findings)
        factory = _store_session(store)
        stmt = select(AlertModel).where(AlertModel.last_seen_utc >= since)
        if end_dt:
            stmt = stmt.where(AlertModel.last_seen_utc <= end_dt)
        if alert_status:
            stmt = stmt.where(AlertModel.status == alert_status)
        if statuses:
            status_list = [s.strip() for s in statuses.split(",") if s.strip()]
            if status_list:
                stmt = stmt.where(AlertModel.status.in_(status_list))
        if severity:
            stmt = stmt.where(AlertModel.severity == severity.casefold())
        if severities:
            sev_list = [s.strip().casefold() for s in severities.split(",") if s.strip()]
            if sev_list:
                stmt = stmt.where(AlertModel.severity.in_(sev_list))
        if host:
            stmt = stmt.where(AlertModel.host.ilike(f"%{host.strip()}%"))
        if rule_id:
            stmt = stmt.where(AlertModel.rule_id.ilike(f"%{rule_id.strip()}%"))
        if verdict:
            stmt = stmt.where(AlertModel.verdict == verdict)
        if case_id:
            with factory() as session:
                case_row = session.get(ThreatCaseModel, case_id)
                if case_row is None:
                    return []
                stmt = stmt.where(AlertModel.alert_uid.in_(case_row.finding_ids_json or ["__none__"]))
        if search and search.strip():
            needle = f"%{search.strip()}%"
            stmt = stmt.where(
                AlertModel.alert_uid.ilike(needle)
                | AlertModel.rule_id.ilike(needle)
                | AlertModel.title.ilike(needle)
                | AlertModel.host.ilike(needle)
                | AlertModel.description.ilike(needle)
            )
        stmt = stmt.order_by(AlertModel.last_seen_utc.desc()).limit(limit)
        with factory() as session:
            rows = list(session.execute(stmt).scalars())
    except Exception as exc:
        logger.exception("alert query failed")
        raise HTTPException(status_code=503, detail="Alert service unavailable") from exc
    if mitre:
        mitre_up = mitre.upper()
        rows = [row for row in rows if any(mitre_up in t for t in format_mitre_techniques(row.tags_json))]
    return [AlertItem(alert_uid=row.alert_uid, rule_id=row.rule_id, title=row.title, severity=row.severity,
                       confidence=row.confidence, description=row.description, host=row.host,
                       first_seen_utc=row.first_seen_utc, last_seen_utc=row.last_seen_utc,
                       event_uids=row.event_uids_json, tags=row.tags_json, correlation=row.correlation,
                       status=row.status, verdict=row.verdict, history=row.history_json) for row in rows]


@router.patch("/alerts/{alert_uid}", response_model=AlertItem)
def update_alert(
    alert_uid: str,
    payload: AlertStatusUpdate,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> AlertItem:
    limiter.check(request)
    factory = _store_session(store)
    now = datetime.now(UTC)
    with factory() as session:
        row = session.get(AlertModel, alert_uid)
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found; refresh the alert list")
        row.status = payload.status
        row.updated_at_utc = now
        row.history_json = [*row.history_json, {"status": payload.status, "at_utc": now.isoformat(), "actor": "analyst"}][-100:]
        session.commit()
        session.refresh(row)
        return AlertItem(alert_uid=row.alert_uid, rule_id=row.rule_id, title=row.title,
                         severity=row.severity, confidence=row.confidence, description=row.description,
                         host=row.host, first_seen_utc=row.first_seen_utc, last_seen_utc=row.last_seen_utc,
                         event_uids=row.event_uids_json, tags=row.tags_json, correlation=row.correlation,
                         status=row.status, verdict=row.verdict, history=row.history_json)


@router.patch("/alerts/{alert_uid}/feedback", response_model=AlertItem)
def update_alert_feedback(
    alert_uid: str,
    payload: AlertFeedbackUpdate,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> AlertItem:
    limiter.check(request)
    factory = _store_session(store)
    now = datetime.now(UTC)
    with factory() as session:
        row = session.get(AlertModel, alert_uid)
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found; refresh the alert list")
        row.verdict = payload.verdict
        row.updated_at_utc = now
        row.history_json = [
            *row.history_json,
            {"verdict": payload.verdict, "at_utc": now.isoformat(), "actor": "analyst"},
        ][-100:]
        session.commit()
        session.refresh(row)
        return AlertItem(
            alert_uid=row.alert_uid, rule_id=row.rule_id, title=row.title, severity=row.severity,
            confidence=row.confidence, description=row.description, host=row.host,
            first_seen_utc=row.first_seen_utc, last_seen_utc=row.last_seen_utc,
            event_uids=row.event_uids_json, tags=row.tags_json, correlation=row.correlation,
            status=row.status, verdict=row.verdict, history=row.history_json,
        )


@router.get("/cases", response_model=list[ThreatCaseItem])
def list_cases(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=10080)] = 10080,
    case_status: Annotated[str | None, Query(alias="status")] = None,
    statuses: Annotated[str | None, Query(max_length=128)] = None,
    severity: Annotated[str | None, Query(max_length=32)] = None,
    severities: Annotated[str | None, Query(max_length=128)] = None,
    host: Annotated[str | None, Query(max_length=128)] = None,
    mitre: Annotated[str | None, Query(max_length=32)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[ThreatCaseItem]:
    limiter.check(request)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    try:
        _start, _end, _events, findings, _coverage = _evaluate(store, window_minutes, host, start_dt, end_dt)
        _upsert_alerts(store, findings)
        _sync_cases(store, findings)
        factory = _store_session(store)
        stmt = select(ThreatCaseModel)
        if case_status:
            stmt = stmt.where(ThreatCaseModel.status == case_status)
        if statuses:
            st_list = [s.strip() for s in statuses.split(",") if s.strip()]
            if st_list:
                stmt = stmt.where(ThreatCaseModel.status.in_(st_list))
        if severity:
            stmt = stmt.where(ThreatCaseModel.severity == severity.casefold())
        if severities:
            sev_list = [s.strip().casefold() for s in severities.split(",") if s.strip()]
            if sev_list:
                stmt = stmt.where(ThreatCaseModel.severity.in_(sev_list))
        if host:
            stmt = stmt.where(ThreatCaseModel.host.ilike(f"%{host.strip()}%"))
        if start_dt:
            stmt = stmt.where(ThreatCaseModel.last_seen_utc >= start_dt)
        if end_dt:
            stmt = stmt.where(ThreatCaseModel.last_seen_utc <= end_dt)
        if search and search.strip():
            needle = f"%{search.strip()}%"
            stmt = stmt.where(
                ThreatCaseModel.case_id.ilike(needle)
                | ThreatCaseModel.classification.ilike(needle)
                | ThreatCaseModel.host.ilike(needle)
            )
        stmt = stmt.order_by(ThreatCaseModel.last_seen_utc.desc()).limit(limit)
        with factory() as session:
            rows = list(session.execute(stmt).scalars())
    except Exception as exc:
        logger.exception("case query failed")
        raise HTTPException(status_code=503, detail="Threat case service unavailable") from exc
    items: list[ThreatCaseItem] = []
    for row in rows:
        mitre_list = sorted(
            {
                t
                for finding in findings
                if finding.alert_uid in row.finding_ids_json
                for t in format_mitre_techniques(finding.tags)
            }
        )
        if mitre and not any(mitre.upper() in t for t in mitre_list):
            continue
        items.append(
            ThreatCaseItem(
                case_id=row.case_id,
                classification=row.classification,
                severity=row.severity,
                confidence=row.confidence,
                host=row.host,
                status=row.status,
                alert_ids=row.finding_ids_json,
                evidence_event_uids=row.evidence_uids_json,
                first_seen_utc=row.first_seen_utc,
                last_seen_utc=row.last_seen_utc,
                notes=row.notes_json,
                history=row.history_json,
                mitre=mitre_list,
            )
        )
    return items


@router.patch("/cases/{case_id}", response_model=ThreatCaseItem)
def update_case(
    case_id: str,
    payload: CaseStatusUpdate,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> ThreatCaseItem:
    limiter.check(request)
    factory = _store_session(store)
    now = datetime.now(UTC)
    with factory() as session:
        row = session.get(ThreatCaseModel, case_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Threat case not found")
        row.status = payload.status
        row.updated_at_utc = now
        if payload.note:
            row.notes_json = [*row.notes_json, {"text": payload.note, "at_utc": now.isoformat(), "actor": "analyst"}][-100:]
        row.history_json = [*row.history_json, {"status": payload.status, "at_utc": now.isoformat(), "actor": "analyst"}][-100:]
        session.commit()
        return ThreatCaseItem(case_id=row.case_id, classification=row.classification, severity=row.severity,
                              confidence=row.confidence, host=row.host, status=row.status,
                              alert_ids=row.finding_ids_json, evidence_event_uids=row.evidence_uids_json,
                              first_seen_utc=row.first_seen_utc, last_seen_utc=row.last_seen_utc,
                              notes=row.notes_json, history=row.history_json, mitre=[])


def _graph(
    events: list[NormalizedEvent],
    findings: list[DetectionFinding],
    *,
    confirmed_alert_uids: set[str] | None = None,
    focus_node_id: str | None = None,
    search: str | None = None,
    state_filter: str | None = None,
    max_nodes: int = 160,
) -> dict[str, object]:
    confirmed_uids = confirmed_alert_uids or set()
    referenced = {uid for finding in findings for uid in finding.event_uids}
    priority_eids = {1, 3, 11, 13, 15, 22, 104, 106, 140, 1102, 1116, 1117, 4103, 4104, 4624, 4625, 4648, 4688, 4697, 4698, 4702, 4719, 7045}
    # Prioritize finding-linked events before ordinary background events
    finding_events_all = [ev for ev in events if ev.event_uid in referenced]
    other_relevant = [ev for ev in events if ev.event_uid not in referenced and ev.event_id in priority_eids]
    relevant = [*finding_events_all, *other_relevant]
    bounded_events = relevant[:2000]

    nodes: dict[str, dict[str, object]] = {}
    edges: dict[str, dict[str, object]] = {}

    def entity(kind: str, value: str, event: NormalizedEvent, *, label: str | None = None, meta: dict[str, str] | None = None) -> str:
        key = f"{kind}:{hashlib.sha256(value.casefold().encode()).hexdigest()[:24]}"
        node = nodes.setdefault(
            key,
            {
                "id": key,
                "label": (label or value)[:160],
                "type": kind,
                "state": "observed",
                "first_seen_utc": event.event_time_utc.isoformat(),
                "last_seen_utc": event.event_time_utc.isoformat(),
                "evidence_event_uids": [],
                "metadata": {"relationship_origin": "directly_observed", **(meta or {})},
            },
        )
        node["first_seen_utc"] = min(str(node["first_seen_utc"]), event.event_time_utc.isoformat())
        node["last_seen_utc"] = max(str(node["last_seen_utc"]), event.event_time_utc.isoformat())
        cast_uids = node["evidence_event_uids"]
        if isinstance(cast_uids, list) and event.event_uid not in cast_uids and len(cast_uids) < 200:
            cast_uids.append(event.event_uid)
        return key

    def link(
        src: str,
        dst: str,
        label: str,
        event: NormalizedEvent,
        *,
        state: str = "observed",
        origin: str = "directly_observed",
        explanation: str = "",
        extra_uids: list[str] | None = None,
    ) -> None:
        if src == dst or src not in nodes or dst not in nodes:
            return
        slug = hashlib.sha1(label.encode("utf-8")).hexdigest()[:8]
        edge_id = f"{src}>{dst}:{slug}"
        existing = edges.get(edge_id)
        uids_to_add = extra_uids or [event.event_uid]
        if existing is None:
            edges[edge_id] = {
                "id": edge_id,
                "source": src,
                "target": dst,
                "label": label,
                "timestamp_utc": event.event_time_utc.isoformat(),
                "state": state,
                "origin": origin,
                "explanation": explanation or f"{label} observed in Event ID {event.event_id} on {event.host}.",
                "evidence_event_uids": list(dict.fromkeys(uids_to_add))[:100],
            }
        else:
            existing_uids = existing["evidence_event_uids"]
            if isinstance(existing_uids, list):
                for u in uids_to_add:
                    if u not in existing_uids and len(existing_uids) < 100:
                        existing_uids.append(u)
            if state == "confirmed" or (state == "suspicious" and existing["state"] == "observed"):
                existing["state"] = state

    for event in bounded_events:
        ent = extract_event_entities(event)
        event_key = entity(
            "event",
            event.event_uid,
            event,
            label=f"EID {event.event_id} · {event.host}",
            meta={"event_uid": event.event_uid, "event_id": str(event.event_id), "channel": event.channel},
        )
        host_key = entity("host", event.host, event, meta={"host": event.host})
        link(event_key, host_key, "observed on host", event, explanation=f"Event ID {event.event_id} occurred on host {event.host}.")

        user_key: str | None = None
        if ent.get("user"):
            user_val = str(ent["user"])
            if user_val.upper() not in {"-", "SYSTEM"}:
                user_key = entity("user", user_val, event, meta={"host": event.host})
                link(event_key, user_key, "observed user", event, explanation=f"Account '{user_val}' recorded in Event ID {event.event_id}.")
                link(host_key, user_key, "host account", event, explanation=f"Account '{user_val}' was active on {event.host}.")

        proc_key: str | None = None
        if ent.get("process"):
            proc_val = str(ent["process"])
            proc_key = entity("process", proc_val, event, label=proc_val.rsplit("\\", 1)[-1], meta={"full_path": proc_val, "host": event.host})
            link(event_key, proc_key, "observed process", event, explanation=f"Process '{proc_val}' recorded in Event ID {event.event_id}.")
            if user_key:
                link(user_key, proc_key, "executed process", event, explanation=f"User '{ent['user']}' executed '{proc_val.rsplit('\\', 1)[-1]}'.")

        if ent.get("parent_process"):
            parent_val = str(ent["parent_process"])
            parent_key = entity("process", parent_val, event, label=parent_val.rsplit("\\", 1)[-1], meta={"full_path": parent_val, "host": event.host})
            link(event_key, parent_key, "parent process in event", event, explanation=f"Parent process '{parent_val}' recorded in Event ID {event.event_id}.")
            if proc_key:
                link(parent_key, proc_key, "spawned process", event, explanation=f"'{parent_val.rsplit('\\', 1)[-1]}' spawned '{str(ent['process']).rsplit('\\', 1)[-1]}'.")

        file_key: str | None = None
        if ent.get("file_path"):
            fp_val = str(ent["file_path"])
            file_key = entity("file", fp_val, event, label=fp_val.rsplit("\\", 1)[-1], meta={"full_path": fp_val})
            link(event_key, file_key, "observed file", event)
            if proc_key:
                link(proc_key, file_key, "accessed file", event, explanation=f"Process touched file '{fp_val}'.")

        for h in ent.get("hashes", [])[:2]:
            hash_label = str(h["label"])
            hash_key = entity("hash", hash_label, event, label=hash_label[:26] + "…", meta={"algorithm": h["algorithm"], "digest": h["value"]})
            link(event_key, hash_key, "observed hash", event)
            if file_key:
                link(file_key, hash_key, "file hash", event, explanation=f"File hash {hash_label} directly observed.")
            elif proc_key:
                link(proc_key, hash_key, "binary hash", event, explanation=f"Process binary hash {hash_label} directly observed.")

        if ent.get("registry_key"):
            reg_val = str(ent["registry_key"])
            reg_key = entity("registry", reg_val, event, label=reg_val.rsplit("\\", 1)[-1], meta={"full_key": reg_val})
            link(event_key, reg_key, "observed registry", event)
            if proc_key:
                link(proc_key, reg_key, "modified registry", event, explanation=f"Process accessed registry key '{reg_val}'.")

        net_keys: list[str] = []
        for ip_val in (ent.get("source_ip"), ent.get("destination_ip")):
            if isinstance(ip_val, str) and ip_val:
                nk = entity("network", ip_val, event, meta={"ip": ip_val})
                net_keys.append(nk)
                link(event_key, nk, "observed network IP", event)
                if proc_key:
                    link(proc_key, nk, "network connection", event, explanation=f"Process communicated with IP {ip_val}.")

        if ent.get("domain"):
            dom_val = str(ent["domain"])
            dom_key = entity("domain", dom_val, event, meta={"domain": dom_val})
            link(event_key, dom_key, "DNS query", event, explanation=f"DNS query for '{dom_val}' observed.")
            if proc_key:
                link(proc_key, dom_key, "queried domain", event, explanation=f"Process queried domain '{dom_val}'.")
            for nk in net_keys:
                link(dom_key, nk, "associated IP", event, explanation=f"DNS query '{dom_val}' observed with IP in same event.")

    event_map = {event.event_uid: event for event in bounded_events}
    for finding in findings:
        finding_events = [event_map[uid] for uid in finding.event_uids if uid in event_map]
        if not finding_events:
            continue
        seed = finding_events[0]
        is_confirmed = finding.alert_uid in confirmed_uids
        alert_state = "confirmed" if is_confirmed else "suspicious"
        alert_key = entity(
            "alert",
            finding.alert_uid,
            seed,
            label=finding.title,
            meta={
                "alert_uid": finding.alert_uid,
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "host": finding.host,
                "relationship_origin": "deterministic_finding",
            },
        )
        nodes[alert_key]["label"] = finding.title
        nodes[alert_key]["state"] = alert_state
        nodes[alert_key]["metadata"] = {
            "alert_uid": finding.alert_uid,
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "host": finding.host,
            "relationship_origin": "deterministic_finding",
        }
        origin = "deterministic_correlation" if finding.correlation else "deterministic_rule_match"
        for event in finding_events:
            event_key = entity("event", event.event_uid, event)
            nodes[event_key]["state"] = alert_state if is_confirmed else "suspicious"
            link(
                alert_key,
                event_key,
                "rule evidence",
                event,
                state=alert_state,
                origin=origin,
                explanation=f"Deterministic rule '{finding.rule_id}' matched stored event {event.event_uid}.",
            )
        if not (finding.correlation or finding.severity in {"high", "critical"}):
            continue
        day = finding.first_seen_utc.astimezone(UTC).date().isoformat()
        case_key_value = "case-" + hashlib.sha256(f"{finding.host}|{day}".encode()).hexdigest()[:24]
        case_key = entity(
            "incident",
            case_key_value,
            seed,
            label=case_key_value,
            meta={"case_id": case_key_value, "relationship_origin": "case_grouping", "host": finding.host},
        )
        nodes[case_key]["label"] = case_key_value
        nodes[case_key]["state"] = alert_state
        nodes[case_key]["metadata"] = {"case_id": case_key_value, "relationship_origin": "case_grouping", "host": finding.host}
        link(
            case_key,
            alert_key,
            "groups alert",
            seed,
            state=alert_state,
            origin="deterministic_correlation",
            explanation=f"Threat case '{case_key_value}' groups qualifying finding '{finding.title}' on {finding.host}.",
            extra_uids=finding.event_uids,
        )

    # Apply focus_node_id expansion or search/state filtering and node cap cleanly
    selected_ids: set[str] | None = None
    if focus_node_id and focus_node_id in nodes:
        hop1 = {focus_node_id}
        for e in edges.values():
            if e["source"] == focus_node_id:
                hop1.add(str(e["target"]))
            elif e["target"] == focus_node_id:
                hop1.add(str(e["source"]))
        hop2 = set(hop1)
        for e in edges.values():
            if e["source"] in hop1:
                hop2.add(str(e["target"]))
            elif e["target"] in hop1:
                hop2.add(str(e["source"]))
        selected_ids = hop2

    if search and search.strip():
        needle = search.strip().casefold()
        matched = {
            nid
            for nid, node in nodes.items()
            if needle in str(node["label"]).casefold()
            or needle in str(node["type"]).casefold()
            or needle in json.dumps(node["metadata"], default=str).casefold()
            or any(needle in str(u).casefold() for u in (node["evidence_event_uids"] if isinstance(node["evidence_event_uids"], list) else []))
        }
        # Include 1-hop neighbors of matched nodes for context
        expanded = set(matched)
        for e in edges.values():
            if e["source"] in matched:
                expanded.add(str(e["target"]))
            if e["target"] in matched:
                expanded.add(str(e["source"]))
        selected_ids = expanded if selected_ids is None else selected_ids.intersection(expanded)

    if state_filter and state_filter.strip():
        sf = state_filter.strip().casefold()
        state_matched = {nid for nid, node in nodes.items() if str(node["state"]).casefold() == sf}
        selected_ids = state_matched if selected_ids is None else selected_ids.intersection(state_matched)

    if selected_ids is not None:
        final_nodes = [nodes[nid] for nid in selected_ids if nid in nodes]
    else:
        final_nodes = list(nodes.values())

    graph_truncated = len(relevant) > 2000 or len(final_nodes) > max_nodes
    if len(final_nodes) > max_nodes:
        # Prioritize incidents, alerts, processes, users, network/domains/hashes/files before background events
        type_priority = {
            "incident": 0,
            "alert": 1,
            "host": 2,
            "user": 3,
            "process": 4,
            "network": 5,
            "domain": 6,
            "hash": 7,
            "file": 8,
            "registry": 9,
            "event": 10,
        }
        final_nodes.sort(
            key=lambda n: (
                0 if n["state"] in {"confirmed", "suspicious"} else 1,
                type_priority.get(str(n["type"]), 99),
                -len(n["evidence_event_uids"]) if isinstance(n["evidence_event_uids"], list) else 0,
            )
        )
        final_nodes = final_nodes[:max_nodes]

    final_node_ids = {str(n["id"]) for n in final_nodes}
    final_edges = [
        e
        for e in edges.values()
        if str(e["source"]) in final_node_ids and str(e["target"]) in final_node_ids
    ]

    return {
        "nodes": final_nodes,
        "edges": final_edges,
        "total_nodes_available": len(nodes),
        "events_used": len(bounded_events),
        "truncated": graph_truncated,
        "relationship_policy": "observed_and_deterministic_only",
    }


@router.get("/attack-graph")
def attack_graph(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    window_minutes: Annotated[int, Query(ge=1, le=10080)] = 1440,
    host: Annotated[str | None, Query(max_length=128)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    state: Annotated[str | None, Query(max_length=32)] = None,
    focus_node_id: Annotated[str | None, Query(max_length=128)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    max_nodes: Annotated[int, Query(ge=10, le=500)] = 160,
) -> dict[str, object]:
    limiter.check(request)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    try:
        _start, _end, events, findings, coverage = _evaluate(store, window_minutes, host, start_dt, end_dt)
        alert_states = _upsert_alerts(store, findings)
        _sync_cases(store, findings)
        confirmed_uids = {uid for uid, row in alert_states.items() if row.verdict == "true_positive"}
        graph = _graph(
            events,
            findings,
            confirmed_alert_uids=confirmed_uids,
            focus_node_id=focus_node_id,
            search=search,
            state_filter=state,
            max_nodes=max_nodes,
        )
        return {**graph, "evaluation": coverage.model_dump(mode="json")}
    except Exception as exc:
        logger.exception("attack graph construction failed")
        raise HTTPException(status_code=503, detail="Attack graph unavailable") from exc


@router.get("/attack-graph/evidence")
def attack_graph_evidence(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    uids: Annotated[str, Query(min_length=1, max_length=4000)],
) -> dict[str, object]:
    """Fetch compact supporting event records and linked alerts/cases for a selected graph node or edge."""
    limiter.check(request)
    requested = [u.strip() for u in uids.split(",") if u.strip()][:50]
    get_many = getattr(store, "get_many", None)
    if get_many is not None:
        events = get_many(requested)
    else:
        events = [ev for uid in requested if (ev := store.get(uid)) is not None]

    event_uid_set = {ev.event_uid for ev in events}
    factory = _store_session(store)
    related_alerts: list[dict[str, object]] = []
    related_cases: list[dict[str, object]] = []
    with factory() as session:
        for row in session.execute(select(AlertModel).order_by(AlertModel.last_seen_utc.desc()).limit(200)).scalars():
            if event_uid_set.intersection(row.event_uids_json):
                related_alerts.append(
                    {"alert_uid": row.alert_uid, "title": row.title, "severity": row.severity, "status": row.status, "rule_id": row.rule_id}
                )
        for row in session.execute(select(ThreatCaseModel).order_by(ThreatCaseModel.last_seen_utc.desc()).limit(100)).scalars():
            if event_uid_set.intersection(row.evidence_uids_json):
                related_cases.append(
                    {"case_id": row.case_id, "classification": row.classification, "severity": row.severity, "status": row.status}
                )

    return {
        "events": [to_compact_event(ev).model_dump(mode="json") for ev in events],
        "related_alerts": related_alerts[:20],
        "related_cases": related_cases[:20],
    }


@router.get("/reports", response_model=list[ReportSummary])
def list_reports(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    search: Annotated[str | None, Query(max_length=200)] = None,
    report_type: Annotated[str | None, Query(max_length=32)] = None,
    host: Annotated[str | None, Query(max_length=128)] = None,
    start_time: Annotated[str | None, Query(max_length=64)] = None,
    end_time: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ReportSummary]:
    limiter.check(request)
    start_dt = _parse_optional_dt(start_time, "start_time")
    end_dt = _parse_optional_dt(end_time, "end_time")
    factory = _store_session(store)
    stmt = select(ReportModel)
    if report_type:
        stmt = stmt.where(ReportModel.report_type == report_type)
    if start_dt:
        stmt = stmt.where(ReportModel.created_at_utc >= start_dt)
    if end_dt:
        stmt = stmt.where(ReportModel.created_at_utc <= end_dt)
    if search and search.strip():
        needle = f"%{search.strip()}%"
        stmt = stmt.where(
            ReportModel.report_id.ilike(needle)
            | ReportModel.title.ilike(needle)
            | ReportModel.report_type.ilike(needle)
        )
    stmt = stmt.order_by(ReportModel.created_at_utc.desc()).limit(limit)
    with factory() as session:
        rows = list(session.execute(stmt).scalars())
    summaries: list[ReportSummary] = []
    for row in rows:
        scope_host = None
        scope = row.payload_json.get("investigation_scope")
        if isinstance(scope, dict):
            scope_host = scope.get("monitored_host")
        if host and host.strip():
            if not scope_host or host.strip().casefold() not in str(scope_host).casefold():
                continue
        evidence_count = row.payload_json.get("evidence_count", 0)
        findings_count = row.payload_json.get("findings_count", 0)
        summaries.append(ReportSummary(
            report_id=row.report_id, report_type=row.report_type, title=row.title,
            created_at_utc=row.created_at_utc, start_time_utc=row.start_time_utc,
            end_time_utc=row.end_time_utc,
            evidence_count=evidence_count if isinstance(evidence_count, int) else 0,
            findings_count=findings_count if isinstance(findings_count, int) else 0,
            host=str(scope_host) if scope_host else None,
        ))
    return summaries


@router.post("/reports", response_model=ReportSummary, status_code=201)
def create_report(
    payload: ReportCreate,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> ReportSummary:
    limiter.check(request)
    try:
        start_dt = _parse_optional_dt(payload.start_time, "start_time")
        end_dt = _parse_optional_dt(payload.end_time, "end_time")
        start, end, events, findings, coverage = _evaluate(store, payload.window_minutes, payload.host, start_dt, end_dt)
        _upsert_alerts(store, findings)
        _sync_cases(store, findings)
        report_id = f"rpt-{uuid.uuid4().hex}"
        session_factory = _store_session(store)
        with session_factory() as session:
            alert_rows = list(session.execute(
                select(AlertModel).where(AlertModel.alert_uid.in_([f.alert_uid for f in findings[:PERSIST_LIMIT]]))
            ).scalars()) if findings else []
            related_cases = list(session.execute(select(ThreatCaseModel)).scalars())
        alert_ids = {row.alert_uid for row in alert_rows}
        case_rows = [row for row in related_cases if alert_ids.intersection(row.finding_ids_json)]
        if payload.case_id:
            case_rows = [row for row in related_cases if row.case_id == payload.case_id]
        now = datetime.now(UTC)
        scope_label = f" ({payload.host})" if payload.host else f" ({payload.case_id})" if payload.case_id else ""
        default_title = f"{payload.report_type.replace('_', ' ').title()} Security Report{scope_label} — {end:%Y-%m-%d %H:%M UTC}"
        title = payload.title.strip() if payload.title and payload.title.strip() else default_title
        payload_json = build_structured_report(
            report_id=report_id,
            report_type=payload.report_type,
            title=title,
            created_at=now,
            start=start,
            end=end,
            window_minutes=payload.window_minutes,
            host=payload.host,
            events=events,
            findings=findings,
            coverage=coverage.model_dump(mode="json"),
            alert_rows=alert_rows,
            case_rows=case_rows,
            case_id=payload.case_id,
            finding_id=payload.finding_id,
        )
        factory = _store_session(store)
        with factory() as session:
            row = ReportModel(
                report_id=report_id,
                report_type=payload.report_type,
                title=title,
                created_at_utc=now,
                start_time_utc=start,
                end_time_utc=end,
                payload_json=payload_json,
            )
            session.add(row)
            session.commit()
        return ReportSummary(
            report_id=report_id,
            report_type=payload.report_type,
            title=row.title,
            created_at_utc=now,
            start_time_utc=start,
            end_time_utc=end,
            evidence_count=int(payload_json.get("evidence_count", 0)),
            findings_count=int(payload_json.get("findings_count", 0)),
            host=str(payload_json["investigation_scope"]["monitored_host"]) if isinstance(payload_json.get("investigation_scope"), dict) else payload.host,
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("report generation failed")
        raise HTTPException(status_code=503, detail="Report generation failed") from exc


@router.get("/reports/{report_id}")
def get_report(
    report_id: str,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> dict[str, object]:
    limiter.check(request)
    factory = _store_session(store)
    with factory() as session:
        row = session.get(ReportModel, report_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Report not found")
        return {"report_id": row.report_id, "report_type": row.report_type, "title": row.title,
                "created_at_utc": row.created_at_utc, "start_time_utc": row.start_time_utc,
                "end_time_utc": row.end_time_utc, **row.payload_json}


@router.get("/reports/{report_id}/export.pdf")
def export_report_pdf(
    report_id: str,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> Response:
    limiter.check(request)
    factory = _store_session(store)
    with factory() as session:
        row = session.get(ReportModel, report_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Report not found")
        report = {
            "report_id": row.report_id,
            "report_type": row.report_type,
            "title": row.title,
            "created_at_utc": row.created_at_utc.isoformat(),
            "start_time_utc": row.start_time_utc.isoformat(),
            "end_time_utc": row.end_time_utc.isoformat(),
            **row.payload_json,
        }
    return Response(
        content=_render_report_pdf(report),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_id}.pdf"'},
    )
