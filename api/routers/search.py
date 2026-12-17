"""Smart search parsing and context-aware autocomplete suggestions."""

from __future__ import annotations

import threading
import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from api.dependencies import RateLimiter, get_api_rate_limiter, get_event_store
from trace_soc.detect.engine import rule_inventory
from trace_soc.detect.enrichment import EVENT_ID_LABELS
from trace_soc.search import ParsedSearchResult, parse_smart_query
from trace_soc.store.base import EventStore
from trace_soc.store.models import AlertModel, ReportModel, ThreatCaseModel

router = APIRouter(prefix="/search", tags=["Search"])

_facet_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_facet_cache_lock = threading.Lock()
_FACET_TTL_SECONDS = 5.0


def invalidate_search_cache() -> None:
    """Invalidate cached search facets when underlying data changes."""
    with _facet_cache_lock:
        _facet_cache.clear()


class SearchParseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(default="", max_length=500)
    module: str = Field(default="all", max_length=64)


class SearchSuggestionItem(BaseModel):
    value: str
    label: str
    category: str
    insert_text: str


class SearchSuggestionsResponse(BaseModel):
    module: str
    facets: dict[str, Any]
    suggestions: list[SearchSuggestionItem]
    hints: list[str]


_MODULE_HINTS: dict[str, list[str]] = {
    "overview": [
        "Show today's critical alerts",
        "Find failed logins from the last hour",
        "Show active threat cases",
    ],
    "monitoring": [
        "4625",
        "Show suspicious PowerShell events",
        "Find failed logins from the last hour",
        "host:win11-lab-vm",
    ],
    "findings": [
        "Show unresolved high-severity findings",
        "T1059.001",
        "socp-powershell-encoded",
    ],
    "alerts": [
        "Show today's critical alerts",
        "status:new severity:high",
        "Show alerts associated with case-",
    ],
    "cases": [
        "Show active threat cases",
        "severity:critical",
        "T1053.005",
    ],
    "investigation": [
        "Find activity after the suspicious PowerShell event",
        "Find events between 2026-12-01 and 2026-12-17",
        "ip:10.0.0.5",
        "Event ID 4688",
    ],
    "attack-graph": [
        "powershell.exe",
        "suspicious",
        "user:analyst",
    ],
    "analytics": [
        "socp-log-cleared",
        "T1059.001",
        "severity:high",
    ],
    "reports": [
        "executive",
        "findings",
        "threat_case",
    ],
    "upload": [
        ".evtx",
        ".json",
        "error",
    ],
    "settings": [
        "WAL mode",
        "Gemini",
        "/api/v1/events",
    ],
}


def _load_facets(store: EventStore) -> dict[str, Any]:
    cache_key = str(getattr(store, "db_url", id(store)))
    now_mono = time.monotonic()
    with _facet_cache_lock:
        cached = _facet_cache.get(cache_key)
        if cached and now_mono - cached[0] <= _FACET_TTL_SECONDS:
            return cached[1]

    facets: dict[str, Any] = {
        "hosts": [],
        "channels": [],
        "providers": [],
        "event_ids": [],
        "sources": [],
        "users": [],
        "processes": [],
        "ips": [],
        "domains": [],
        "rules": rule_inventory(),
        "alert_uids": [],
        "case_ids": [],
        "report_ids": [],
        "severities": ["critical", "high", "medium", "low", "informational"],
    }
    get_facets = getattr(store, "get_filter_facets", None)
    if get_facets is not None:
        facets.update(get_facets())

    factory = getattr(store, "session_factory", None)
    if factory is not None:
        try:
            with factory() as session:
                facets["alert_uids"] = [
                    str(row[0])
                    for row in session.execute(
                        select(AlertModel.alert_uid).order_by(AlertModel.last_seen_utc.desc()).limit(20)
                    ).all()
                ]
                facets["case_ids"] = [
                    str(row[0])
                    for row in session.execute(
                        select(ThreatCaseModel.case_id).order_by(ThreatCaseModel.last_seen_utc.desc()).limit(20)
                    ).all()
                ]
                facets["report_ids"] = [
                    str(row[0])
                    for row in session.execute(
                        select(ReportModel.report_id).order_by(ReportModel.created_at_utc.desc()).limit(20)
                    ).all()
                ]
        except Exception:
            pass

    with _facet_cache_lock:
        _facet_cache[cache_key] = (time.monotonic(), facets)
    return facets


@router.post(
    "/parse",
    response_model=ParsedSearchResult,
    summary="Translate a natural-language or hybrid search query into validated filters",
)
def parse_search_query(
    payload: SearchParseRequest,
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
) -> ParsedSearchResult:
    limiter.check(request)
    return parse_smart_query(payload.query, module=payload.module, store=store)


@router.get(
    "/suggestions",
    response_model=SearchSuggestionsResponse,
    summary="Return context-aware filter facets, autocomplete suggestions, and search hints",
)
def search_suggestions(
    request: Request,
    store: Annotated[EventStore, Depends(get_event_store)],
    limiter: Annotated[RateLimiter, Depends(get_api_rate_limiter)],
    module: Annotated[str, Query(max_length=64)] = "all",
    q: Annotated[str, Query(max_length=200)] = "",
) -> SearchSuggestionsResponse:
    limiter.check(request)
    facets = _load_facets(store)
    needle = q.strip().casefold()
    suggestions: list[SearchSuggestionItem] = []

    def add(value: str, label: str, category: str, insert_text: str) -> None:
        if needle and needle not in value.casefold() and needle not in label.casefold():
            return
        if len(suggestions) < 25:
            suggestions.append(
                SearchSuggestionItem(
                    value=value, label=label, category=category, insert_text=insert_text
                )
            )

    for h in facets.get("hosts", []):
        add(str(h), f"Host: {h}", "host", f"host:{h}")
    for eid in facets.get("event_ids", []):
        label = EVENT_ID_LABELS.get(int(eid), f"Event {eid}")
        add(str(eid), f"EID {eid} · {label}", "event_id", f"eid:{eid}")
    for u in facets.get("users", []):
        add(str(u), f"User: {u}", "user", f"user:{u}")
    for p in facets.get("processes", []):
        add(str(p), f"Process: {p}", "process", f"process:{p}")
    for ip in facets.get("ips", []):
        add(str(ip), f"IP: {ip}", "ip", f"ip:{ip}")
    for dom in facets.get("domains", []):
        add(str(dom), f"Domain: {dom}", "domain", f"domain:{dom}")
    for ch in facets.get("channels", []):
        add(str(ch), f"Channel: {ch}", "channel", f'channel:"{ch}"')
    for rule in facets.get("rules", []):
        rid = str(rule.get("rule_id", ""))
        rtitle = str(rule.get("title", rid))
        add(rid, f"Rule: {rtitle} ({rid})", "rule", f"rule:{rid}")
    for cid in facets.get("case_ids", []):
        add(cid, f"Case: {cid}", "case", f"case:{cid}")
    for aid in facets.get("alert_uids", []):
        add(aid, f"Alert: {aid}", "alert", f"alert:{aid}")
    for rid in facets.get("report_ids", []):
        add(rid, f"Report: {rid}", "report", f"report:{rid}")

    hints = _MODULE_HINTS.get(module, _MODULE_HINTS["investigation"])
    return SearchSuggestionsResponse(
        module=module,
        facets=facets,
        suggestions=suggestions,
        hints=hints,
    )
