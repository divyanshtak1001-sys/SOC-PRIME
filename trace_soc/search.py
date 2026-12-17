"""Deterministic, auditable natural-language and structured query parser.

Translates plain-language analyst queries into validated structured filters,
preserving exact identifiers (Event IDs, IP addresses, hashes, SIDs, UIDs,
MITRE IDs) without fuzzy mutation, and returning transparent filter chips and
ambiguity warnings when a query is underspecified.
"""

from __future__ import annotations

import difflib
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from trace_soc.schema import EventFilter
from trace_soc.store.base import EventStore
from trace_soc.timeutil import parse_iso_utc

_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_HASH_RE = re.compile(r"\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_MITRE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_SID_RE = re.compile(r"\b(S-1-\d+(?:-\d+)+)\b", re.IGNORECASE)
_UID_RE = re.compile(r"\b((?:evt|alert|case|rpt)-[a-f0-9]{8,64})\b", re.IGNORECASE)
_RULE_ID_RE = re.compile(r"\b(socp-[a-z0-9-]+)\b", re.IGNORECASE)
_EID_EXPLICIT_RE = re.compile(r"\b(?:event\s*(?:id)?|eid)\s*[:=#]?\s*(\d{1,5})\b", re.IGNORECASE)
_KV_RE = re.compile(
    r"\b(host|user|sid|process|channel|provider|ip|domain|hash|rule|severity|status|eid|event_id|mitre|case|alert|report)\s*[:=]\s*(\"[^\"]+\"|'[^']+'|\S+)",
    re.IGNORECASE,
)
_BETWEEN_DATES_RE = re.compile(
    r"\bbetween\s+(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?)\s+(?:and|to)\s+(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?)",
    re.IGNORECASE,
)
_FROM_TO_DATES_RE = re.compile(
    r"\bfrom\s+(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?)\s+to\s+(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?)",
    re.IGNORECASE,
)
_LAST_DURATION_RE = re.compile(
    r"\blast\s+(\d+)\s*(minute|minutes|min|mins|hour|hours|hr|hrs|day|days)\b",
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|io|local|internal|lan|edu|gov|ru|cn|info|biz|co|uk|de|xyz|top))\b",
    re.IGNORECASE,
)
_PROCESS_EXE_RE = re.compile(r"\b([a-z0-9_.-]+\.(?:exe|ps1|bat|cmd|vbs|dll|msi|scr))\b", re.IGNORECASE)

_SAFE_KEYWORDS = {
    "critical",
    "high",
    "medium",
    "low",
    "informational",
    "powershell",
    "failed",
    "logins",
    "login",
    "logon",
    "unresolved",
    "active",
    "open",
    "resolved",
    "closed",
    "acknowledged",
    "investigating",
    "escalated",
    "contained",
    "today",
    "yesterday",
    "suspicious",
    "scheduled",
    "service",
    "defender",
    "cleared",
    "persistence",
    "security",
    "sysmon",
    "windows",
}

_STOP_WORDS = {
    "show",
    "find",
    "get",
    "list",
    "search",
    "me",
    "all",
    "the",
    "a",
    "an",
    "for",
    "from",
    "with",
    "in",
    "on",
    "of",
    "to",
    "and",
    "or",
    "that",
    "are",
    "is",
    "related",
    "associated",
    "activity",
    "events",
    "event",
    "alerts",
    "alert",
    "findings",
    "finding",
    "cases",
    "case",
    "threat",
    "reports",
    "report",
    "records",
    "last",
    "hour",
    "hours",
    "today",
    "todays",
    "today's",
    "yesterday",
    "between",
    "this",
    "these",
    "two",
    "dates",
    "my",
    "host",
    "severity",
    "high-severity",
    "low-severity",
    "medium-severity",
    "critical-severity",
    "after",
    "before",
    "suspicious",
    "malware",
    "address",
    "ip",
}


class FilterChip(BaseModel):
    """Transparent UI representation of a parsed structured filter."""

    key: str
    label: str
    value: str
    exact: bool = True


class ParsedSearchResult(BaseModel):
    """Validated structured filters produced from a plain-language or hybrid query."""

    raw_query: str
    module: str = "all"
    filters: dict[str, Any] = Field(default_factory=dict)
    chips: list[FilterChip] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    ambiguities: list[str] = Field(default_factory=list)


def _parse_flexible_date(raw: str, *, end_of_day: bool = False) -> datetime | None:
    text = raw.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        suffix = "T23:59:59+00:00" if end_of_day else "T00:00:00+00:00"
        return parse_iso_utc(text + suffix)
    if " " in text and "T" not in text:
        text = text.replace(" ", "T")
    if not text.endswith("Z") and "+" not in text and "-" not in text[10:]:
        text += "Z"
    try:
        return parse_iso_utc(text)
    except Exception:
        return None


def _is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _typo_normalize_word(word: str) -> tuple[str, str | None]:
    """Typo-tolerant normalization ONLY for safe non-identifier English keywords."""
    clean = word.lower().strip(",.?!")
    if len(clean) < 5 or clean in _SAFE_KEYWORDS or clean in _STOP_WORDS:
        return clean, None
    # Never alter tokens with digits, dots, slashes, colons, or hyphens
    if any(ch.isdigit() or ch in ".:/\\-_@" for ch in clean):
        return clean, None
    matches = difflib.get_close_matches(clean, _SAFE_KEYWORDS, n=1, cutoff=0.82)
    if matches and matches[0] != clean:
        return matches[0], f"Interpreted '{clean}' as '{matches[0]}'"
    return clean, None


def parse_smart_query(
    query: str,
    *,
    module: str = "all",
    store: EventStore | None = None,
    now: datetime | None = None,
) -> ParsedSearchResult:
    """Parse a plain-language or structured search query into validated filters."""
    current_utc = (now or datetime.now(UTC)).astimezone(UTC)
    raw = query.strip()
    if not raw:
        return ParsedSearchResult(raw_query=query, module=module)

    filters: dict[str, Any] = {}
    chips: list[FilterChip] = []
    notes: list[str] = []
    ambiguities: list[str] = []
    working = raw

    # 1. Extract explicit key:value filters first
    def _consume_kv(match: re.Match[str]) -> str:
        key = match.group(1).lower()
        val = match.group(2).strip().strip('"').strip("'")
        if key in {"eid", "event_id"} and val.isdigit():
            eid = int(val)
            filters["event_id"] = eid
            chips.append(FilterChip(key="event_id", label="Event ID", value=str(eid), exact=True))
        elif key == "host":
            filters["host"] = val.lower()
            chips.append(FilterChip(key="host", label="Host", value=val.lower(), exact=True))
        elif key in {"user", "sid"}:
            if val.upper().startswith("S-1-"):
                filters["sid"] = val
                chips.append(FilterChip(key="sid", label="SID", value=val, exact=True))
            else:
                filters["user"] = val
                chips.append(FilterChip(key="user", label="User", value=val, exact=True))
        elif key == "process":
            filters["process"] = val
            chips.append(FilterChip(key="process", label="Process", value=val, exact=False))
        elif key == "channel":
            filters["channel"] = val
            chips.append(FilterChip(key="channel", label="Channel", value=val, exact=True))
        elif key == "provider":
            filters["provider"] = val
            chips.append(FilterChip(key="provider", label="Provider", value=val, exact=False))
        elif key == "ip":
            filters["ip"] = val
            chips.append(FilterChip(key="ip", label="IP address", value=val, exact=True))
        elif key == "domain":
            filters["domain"] = val
            chips.append(FilterChip(key="domain", label="Domain", value=val, exact=True))
        elif key == "hash":
            filters["file_hash"] = val.lower()
            chips.append(FilterChip(key="file_hash", label="Hash", value=val.lower(), exact=True))
        elif key == "rule":
            filters["rule_id"] = val
            chips.append(FilterChip(key="rule_id", label="Rule", value=val, exact=True))
        elif key == "severity":
            sev = val.lower()
            filters.setdefault("severities", [])
            if sev not in filters["severities"]:
                filters["severities"].append(sev)
            chips.append(FilterChip(key="severity", label="Severity", value=sev, exact=True))
        elif key == "status":
            st = val.lower()
            filters.setdefault("statuses", [])
            if st not in filters["statuses"]:
                filters["statuses"].append(st)
            chips.append(FilterChip(key="status", label="Status", value=st, exact=True))
        elif key == "mitre":
            filters["mitre"] = val.upper()
            chips.append(FilterChip(key="mitre", label="ATT&CK", value=val.upper(), exact=True))
        elif key == "case":
            filters["case_id"] = val
            chips.append(FilterChip(key="case_id", label="Threat Case", value=val, exact=True))
        elif key == "alert":
            filters["alert_uid"] = val
            chips.append(FilterChip(key="alert_uid", label="Alert", value=val, exact=True))
        elif key == "report":
            filters["report_id"] = val
            chips.append(FilterChip(key="report_id", label="Report", value=val, exact=True))
        return " "

    working = _KV_RE.sub(_consume_kv, working)

    # 2. Extract exact date ranges (between X and Y / from X to Y)
    for date_re in (_BETWEEN_DATES_RE, _FROM_TO_DATES_RE):
        m = date_re.search(working)
        if m:
            start_dt = _parse_flexible_date(m.group(1), end_of_day=False)
            end_dt = _parse_flexible_date(m.group(2), end_of_day=True)
            if start_dt and end_dt:
                if start_dt > end_dt:
                    start_dt, end_dt = end_dt, start_dt
                filters["start_time"] = start_dt.isoformat()
                filters["end_time"] = end_dt.isoformat()
                chips.append(
                    FilterChip(
                        key="time_range",
                        label="Range",
                        value=f"{start_dt.strftime('%Y-%m-%d %H:%M')} -> {end_dt.strftime('%Y-%m-%d %H:%M')} UTC",
                        exact=True,
                    )
                )
            working = working[: m.start()] + " " + working[m.end() :]

    # 3. Exact identifiers: UIDs, SIDs, hashes, IPs, MITRE IDs, rule IDs, Event IDs
    for match in _UID_RE.finditer(working):
        uid = match.group(1)
        if uid.startswith("evt-"):
            filters["event_uid"] = uid
            chips.append(FilterChip(key="event_uid", label="Event UID", value=uid, exact=True))
        elif uid.startswith("alert-"):
            filters["alert_uid"] = uid
            chips.append(FilterChip(key="alert_uid", label="Alert ID", value=uid, exact=True))
        elif uid.startswith("case-"):
            filters["case_id"] = uid
            chips.append(FilterChip(key="case_id", label="Threat Case", value=uid, exact=True))
        elif uid.startswith("rpt-"):
            filters["report_id"] = uid
            chips.append(FilterChip(key="report_id", label="Report ID", value=uid, exact=True))
    working = _UID_RE.sub(" ", working)

    for match in _RULE_ID_RE.finditer(working):
        rid = match.group(1)
        filters["rule_id"] = rid
        chips.append(FilterChip(key="rule_id", label="Rule ID", value=rid, exact=True))
    working = _RULE_ID_RE.sub(" ", working)

    for match in _SID_RE.finditer(working):
        sid = match.group(1)
        filters["sid"] = sid
        chips.append(FilterChip(key="sid", label="SID", value=sid, exact=True))
    working = _SID_RE.sub(" ", working)

    for match in _HASH_RE.finditer(working):
        digest = match.group(1).lower()
        filters["file_hash"] = digest
        chips.append(FilterChip(key="file_hash", label="File hash", value=digest, exact=True))
    working = _HASH_RE.sub(" ", working)

    for match in _IPV4_RE.finditer(working):
        candidate = match.group(1)
        if _is_valid_ipv4(candidate):
            filters["ip"] = candidate
            chips.append(FilterChip(key="ip", label="IP address", value=candidate, exact=True))
            working = working.replace(candidate, " ", 1)

    for match in _MITRE_RE.finditer(working):
        tech = match.group(1).upper()
        filters["mitre"] = tech
        chips.append(FilterChip(key="mitre", label="ATT&CK", value=tech, exact=True))
    working = _MITRE_RE.sub(" ", working)

    eid_match = _EID_EXPLICIT_RE.search(working)
    if eid_match:
        eid = int(eid_match.group(1))
        filters["event_id"] = eid
        chips.append(FilterChip(key="event_id", label="Event ID", value=str(eid), exact=True))
        working = working[: eid_match.start()] + " " + working[eid_match.end() :]
    elif re.fullmatch(r"\d{1,5}", working.strip()):
        eid = int(working.strip())
        filters["event_id"] = eid
        chips.append(FilterChip(key="event_id", label="Event ID", value=str(eid), exact=True))
        working = ""

    for match in _PROCESS_EXE_RE.finditer(working):
        proc = match.group(1)
        filters["process"] = proc
        chips.append(FilterChip(key="process", label="Process", value=proc, exact=False))
    working = _PROCESS_EXE_RE.sub(" ", working)

    for match in _DOMAIN_RE.finditer(working):
        dom = match.group(1).lower()
        filters["domain"] = dom
        chips.append(FilterChip(key="domain", label="Domain", value=dom, exact=True))
    working = _DOMAIN_RE.sub(" ", working)

    # 4. Typo-tolerant keyword normalization on remaining prose words
    raw_words = working.split()
    norm_words: list[str] = []
    for word in raw_words:
        norm_w, correction_note = _typo_normalize_word(word)
        norm_words.append(norm_w)
        if correction_note and correction_note not in notes:
            notes.append(correction_note)
    prose = " ".join(norm_words)

    # 5. Relative time expressions
    dur_match = _LAST_DURATION_RE.search(prose)
    if dur_match:
        qty = int(dur_match.group(1))
        unit = dur_match.group(2).lower()
        delta = (
            timedelta(minutes=qty)
            if unit.startswith("min")
            else timedelta(hours=qty)
            if unit.startswith("h")
            else timedelta(days=qty)
        )
        start_dt = current_utc - delta
        filters["start_time"] = start_dt.isoformat()
        filters["end_time"] = current_utc.isoformat()
        chips.append(FilterChip(key="time_range", label="Window", value=f"Last {qty} {unit}", exact=True))
    elif "last hour" in prose or "past hour" in prose:
        start_dt = current_utc - timedelta(hours=1)
        filters["start_time"] = start_dt.isoformat()
        filters["end_time"] = current_utc.isoformat()
        chips.append(FilterChip(key="time_range", label="Window", value="Last 1 hour", exact=True))
    elif "today" in prose or "today's" in prose or "todays" in prose:
        start_dt = current_utc.replace(hour=0, minute=0, second=0, microsecond=0)
        filters["start_time"] = start_dt.isoformat()
        filters["end_time"] = current_utc.isoformat()
        chips.append(FilterChip(key="time_range", label="Window", value="Today (UTC)", exact=True))
    elif "yesterday" in prose:
        end_dt = current_utc.replace(hour=0, minute=0, second=0, microsecond=0)
        start_dt = end_dt - timedelta(days=1)
        filters["start_time"] = start_dt.isoformat()
        filters["end_time"] = end_dt.isoformat()
        chips.append(FilterChip(key="time_range", label="Window", value="Yesterday (UTC)", exact=True))

    # 6. Severity intents
    severities: list[str] = list(filters.get("severities", []))
    for sev in ("critical", "high", "medium", "low", "informational"):
        if re.search(rf"\b{sev}(?:-severity)?\b", prose) and sev not in severities:
            severities.append(sev)
            chips.append(FilterChip(key="severity", label="Severity", value=sev, exact=True))
    if severities:
        filters["severities"] = severities

    # 7. Status intents
    statuses: list[str] = list(filters.get("statuses", []))
    if "unresolved" in prose:
        active_set = ["open", "investigating", "contained"] if module == "cases" else ["new", "acknowledged", "investigating", "escalated"]
        for st in active_set:
            if st not in statuses:
                statuses.append(st)
        chips.append(FilterChip(key="status", label="Status", value="Unresolved", exact=True))
    elif "active" in prose and ("case" in prose or "incident" in prose or module == "cases"):
        for st in ("open", "investigating", "contained"):
            if st not in statuses:
                statuses.append(st)
        chips.append(FilterChip(key="status", label="Status", value="Active", exact=True))
    else:
        for st in ("new", "open", "acknowledged", "investigating", "escalated", "contained", "resolved", "closed"):
            if re.search(rf"\b{st}\b", prose) and st not in statuses:
                statuses.append(st)
                chips.append(FilterChip(key="status", label="Status", value=st, exact=True))
    if statuses:
        filters["statuses"] = statuses

    # 8. Domain-specific behavior intents
    if any(term in prose for term in ("failed login", "failed logins", "failed logon", "failed logons", "authentication failure", "brute force")):
        filters["event_id"] = 4625
        chips.append(FilterChip(key="event_id", label="Event ID", value="4625 (Failed logon)", exact=True))
    elif any(term in prose for term in ("successful login", "successful logon", "logon success")):
        filters["event_id"] = 4624
        chips.append(FilterChip(key="event_id", label="Event ID", value="4624 (Successful logon)", exact=True))
    elif "powershell" in prose or "script block" in prose:
        filters["process"] = filters.get("process") or "powershell"
        filters["event_ids"] = [1, 4103, 4104, 4688]
        chips.append(FilterChip(key="process", label="Process", value="powershell", exact=False))
        chips.append(FilterChip(key="event_ids", label="Event IDs", value="1, 4103, 4104, 4688", exact=True))
    elif "log clear" in prose or "cleared" in prose:
        filters["event_ids"] = [1102, 104]
        chips.append(FilterChip(key="event_ids", label="Event IDs", value="1102, 104 (Log cleared)", exact=True))
    elif "scheduled task" in prose:
        filters["event_ids"] = [106, 140, 4698, 4702]
        chips.append(FilterChip(key="event_ids", label="Event IDs", value="106, 140, 4698, 4702", exact=True))
    elif "service install" in prose or "new service" in prose:
        filters["event_ids"] = [7045, 4697]
        chips.append(FilterChip(key="event_ids", label="Event IDs", value="7045, 4697", exact=True))

    # 9. Temporal pivot ("activity after the suspicious PowerShell event")
    if "after" in prose and "powershell" in prose and store is not None:
        ps_events, _ = store.search(
            EventFilter(event_ids=[1, 4103, 4104, 4688], process="powershell"),
            limit=1,
        )
        if ps_events:
            pivot = ps_events[0].event_time_utc
            filters["start_time"] = pivot.isoformat()
            filters["host"] = filters.get("host") or ps_events[0].host
            # Clear restrictive PowerShell-only filters so all subsequent activity is shown
            filters.pop("process", None)
            filters.pop("event_ids", None)
            chips = [c for c in chips if c.key not in {"process", "event_ids"}]
            chips.append(
                FilterChip(
                    key="start_time",
                    label="After PowerShell",
                    value=f"{pivot.strftime('%Y-%m-%d %H:%M:%S UTC')} on {ps_events[0].host}",
                    exact=True,
                )
            )
            notes.append(
                f"Anchored start time to PowerShell event {ps_events[0].event_uid} ({pivot.isoformat()})."
            )
        else:
            ambiguities.append(
                "No PowerShell event was found in the store to anchor 'after the suspicious PowerShell event'."
            )

    # 10. Channel / host matching against actual stored hosts when unambiguous
    if "security" in prose and "channel" not in filters and "log" in prose:
        filters["channel"] = "Security"
        chips.append(FilterChip(key="channel", label="Channel", value="Security", exact=True))
    elif "sysmon" in prose and "channel" not in filters:
        filters["channel"] = "Microsoft-Windows-Sysmon/Operational"
        chips.append(FilterChip(key="channel", label="Channel", value="Sysmon", exact=True))

    if store is not None and "host" not in filters and "host_contains" not in filters:
        get_facets = getattr(store, "get_filter_facets", None)
        if get_facets is not None:
            facets = get_facets(sample_limit=50)
            known_hosts: list[str] = facets.get("hosts", [])
            matched_hosts = [h for h in known_hosts if h.lower() in prose]
            if len(matched_hosts) == 1:
                filters["host"] = matched_hosts[0]
                chips.append(FilterChip(key="host", label="Host", value=matched_hosts[0], exact=True))
            elif "windows host" in prose or "my windows" in prose:
                win_hosts = [h for h in known_hosts if "win" in h.lower()]
                if len(win_hosts) == 1:
                    filters["host"] = win_hosts[0]
                    chips.append(FilterChip(key="host", label="Host", value=win_hosts[0], exact=True))
                elif win_hosts:
                    filters["host_contains"] = "win"
                    chips.append(FilterChip(key="host_contains", label="Host contains", value="win", exact=False))
                elif known_hosts:
                    notes.append("No host containing 'win' was found; showing hosts from store.")

    # 11. Detect explicit placeholder phrases lacking an identifier
    if ("this ip" in prose or "ip address" in prose) and "ip" not in filters:
        ambiguities.append("No IP address was included in the query. Enter an IPv4 address (e.g. 10.0.0.5).")
    if ("this incident" in prose or "this case" in prose) and "case_id" not in filters:
        ambiguities.append("No Threat Case ID (e.g. case-...) was specified in the query.")
    if "between" in prose and ("two dates" in prose or ("start_time" not in filters)):
        ambiguities.append("Specify two dates, e.g. 'between 2026-12-10 and 2026-12-17'.")

    # 12. Preserve leftover non-stopword search tokens if no structured filter consumed them
    if not filters and not ambiguities:
        remaining = [w for w in norm_words if w not in _STOP_WORDS and w not in _SAFE_KEYWORDS]
        if remaining:
            term = " ".join(remaining)
            filters["search"] = term
            chips.append(FilterChip(key="search", label="Contains", value=term, exact=False))
        else:
            # Fallback: preserve raw query if nothing matched
            filters["search"] = raw
            chips.append(FilterChip(key="search", label="Search", value=raw, exact=False))

    return ParsedSearchResult(
        raw_query=query,
        module=module,
        filters=filters,
        chips=chips,
        notes=notes,
        ambiguities=ambiguities,
    )
