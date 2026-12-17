"""Small, auditable Sigma rule evaluator and bounded event correlation.

The evaluator implements the Sigma selection subset used by the checked-in rules:
field equality, lists, and case-insensitive ``|contains`` selectors combined with
``and``/``or``. Unsupported conditions fail closed when a rule is loaded.
"""

from __future__ import annotations

import fnmatch
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from trace_soc.schema import NormalizedEvent

RULES_PATH = Path(__file__).resolve().parents[2] / "detections" / "windows" / "core.yml"
CORRELATION_RULE_IDS = (
    "socp-correlation-auth-failures",
    "socp-correlation-failures-followed-by-success",
    "socp-correlation-powershell-persistence",
)


class DetectionFinding(BaseModel):
    """A deterministic finding tied to real stored event UIDs."""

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
    correlation: bool = False


@dataclass(frozen=True)
class SigmaRule:
    rule_id: str
    title: str
    severity: str
    description: str
    tags: tuple[str, ...]
    selections: dict[str, dict[str, Any]]
    condition: str


def _load_rules(path: Path = RULES_PATH) -> list[SigmaRule]:
    rules: list[SigmaRule] = []
    for item in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if not isinstance(item, dict):
            continue
        detection = item.get("detection")
        if not isinstance(detection, dict):
            raise ValueError(f"Rule {item.get('id', '<unknown>')} has no detection mapping")
        condition = str(detection.get("condition", "")).strip()
        selections = {key: value for key, value in detection.items() if key != "condition"}
        if not selections or any(not isinstance(value, dict) for value in selections.values()):
            raise ValueError(f"Rule {item.get('id')} has invalid selectors")
        tokens = condition.split()
        if (
            not tokens
            or len(tokens) % 2 == 0
            or any(token not in selections for token in tokens[::2])
            or any(token not in {"and", "or"} for token in tokens[1::2])
        ):
            raise ValueError(f"Rule {item.get('id')} has unsupported condition syntax")
        rules.append(
            SigmaRule(
                rule_id=str(item["id"]),
                title=str(item["title"]),
                severity=str(item.get("level", "low")).lower(),
                description=str(item.get("description", "")),
                tags=tuple(str(tag) for tag in item.get("tags", [])),
                selections=selections,
                condition=condition,
            )
        )
    return rules


def rule_inventory(rules_path: Path = RULES_PATH) -> list[dict[str, str]]:
    """Return checked-in rule metadata plus implemented deterministic correlations."""
    rules = _load_rules(rules_path)
    return [
        {"rule_id": rule.rule_id, "title": rule.title, "type": "sigma"} for rule in rules
    ] + [
        {"rule_id": rule_id, "title": rule_id.removeprefix("socp-correlation-").replace("-", " ").title(), "type": "correlation"}
        for rule_id in CORRELATION_RULE_IDS
    ]


def applicable_rule_ids(events: list[NormalizedEvent], rules_path: Path = RULES_PATH) -> list[str]:
    """Find rules whose event-ID selectors could apply to these observed events."""
    event_ids = {event.event_id for event in events}
    applicable: list[str] = []
    for rule in _load_rules(rules_path):
        selected_ids: set[int] = set()
        for selector in rule.selections.values():
            value = selector.get("event_id")
            selected_ids.update(value if isinstance(value, list) else [value] if isinstance(value, int) else [])
        if selected_ids and event_ids.intersection(selected_ids):
            applicable.append(rule.rule_id)
    if 4625 in event_ids:
        applicable.append("socp-correlation-auth-failures")
    if event_ids.intersection({4624, 4625}):
        applicable.append("socp-correlation-failures-followed-by-success")
    if event_ids.intersection({1, 4103, 4104, 4688}) and event_ids.intersection({106, 140, 4697, 4698, 4702, 7045}):
        applicable.append("socp-correlation-powershell-persistence")
    return sorted(set(applicable))


def _field_value(event: NormalizedEvent, field: str) -> Any:
    if field == "event_id":
        return event.event_id
    if field == "channel":
        return event.channel
    if field == "provider":
        return event.provider or ""
    if field == "host":
        return event.host
    key = field.removeprefix("data.").split("|", 1)[0]
    return event.data.get(key, "")


def _matches_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    values = expected if isinstance(expected, list) else [expected]
    for value in values:
        if modifier == "contains":
            candidates = actual if isinstance(actual, list) else [actual]
            if any(str(value).casefold() in str(candidate).casefold() for candidate in candidates):
                return True
        elif isinstance(actual, (int, float)) and isinstance(value, (int, float)):
            if actual == value:
                return True
        elif fnmatch.fnmatchcase(str(actual).casefold(), str(value).casefold()):
            return True
    return False


def _selection_matches(event: NormalizedEvent, selection: dict[str, Any]) -> bool:
    for field_expr, expected in selection.items():
        field, separator, modifier = field_expr.partition("|")
        if separator and modifier != "contains":
            raise ValueError(f"Unsupported Sigma modifier: {modifier}")
        if not _matches_value(
            _field_value(event, field), expected, modifier if separator else None
        ):
            return False
    return True


def _condition_matches(event: NormalizedEvent, rule: SigmaRule) -> bool:
    values = {
        name: _selection_matches(event, selection) for name, selection in rule.selections.items()
    }
    tokens = rule.condition.split()
    or_groups: list[bool] = []
    current_and = values[tokens[0]]
    for operator, selector in zip(tokens[1::2], tokens[2::2], strict=True):
        if operator == "and":
            current_and = current_and and values[selector]
        else:
            or_groups.append(current_and)
            current_and = values[selector]
    or_groups.append(current_and)
    return any(or_groups)


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence: float,
    description: str,
    host: str,
    events: list[NormalizedEvent],
    tags: list[str],
    correlation: bool = False,
    fingerprint: str | None = None,
) -> DetectionFinding:
    event_uids = sorted({event.event_uid for event in events})
    identity = fingerprint if fingerprint is not None else "|".join(event_uids)
    digest = hashlib.sha256(f"{rule_id}|{host}|{identity}".encode()).hexdigest()[:32]
    return DetectionFinding(
        alert_uid=f"alert-{digest}",
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        description=description,
        host=host,
        first_seen_utc=min(event.event_time_utc for event in events),
        last_seen_utc=max(event.event_time_utc for event in events),
        event_uids=event_uids,
        tags=tags,
        correlation=correlation,
    )


def _text(event: NormalizedEvent) -> str:
    return " ".join(str(value) for value in event.data.values()).casefold()


def detect(events: list[NormalizedEvent], rules_path: Path = RULES_PATH) -> list[DetectionFinding]:
    """Evaluate supported Sigma rules and deterministic correlations over real events."""
    rules = _load_rules(rules_path)
    findings: list[DetectionFinding] = []
    for rule in rules:
        for event in events:
            if _condition_matches(event, rule):
                findings.append(
                    _finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=0.9 if rule.severity == "high" else 0.75,
                        description=rule.description,
                        host=event.host,
                        events=[event],
                        tags=list(rule.tags),
                    )
                )

    failures: dict[tuple[str, str], list[NormalizedEvent]] = {}
    for event in events:
        if event.event_id != 4625:
            continue
        target = str(event.data.get("target_user_name") or event.sid or "unknown").casefold()
        failures.setdefault((event.host, target), []).append(event)
    for (host, target), failure_events in failures.items():
        recent = [
            event
            for event in failure_events
            if event.event_time_utc >= datetime.now(UTC) - timedelta(minutes=10)
        ]
        if len(recent) >= 5:
            findings.append(
                _finding(
                    rule_id="socp-correlation-auth-failures",
                    title="Repeated Authentication Failures",
                    severity="high",
                    confidence=min(0.99, 0.7 + len(recent) * 0.03),
                    description=f"{len(recent)} failed logons for {target} within ten minutes.",
                    host=host,
                    events=recent,
                    tags=["attack.t1110"],
                    correlation=True,
                    fingerprint=target,
                )
            )

    # A successful authentication shortly after failures for the same host and account
    # is stronger sequence evidence than either event class on its own.
    logons: dict[tuple[str, str], dict[str, list[NormalizedEvent]]] = {}
    for event in events:
        if event.event_id not in {4624, 4625}:
            continue
        account = str(
            event.data.get("target_user_name")
            or event.data.get("target_account")
            or event.sid
            or ""
        ).casefold()
        if not account or account in {"-", "unknown", "system"}:
            continue
        kind = "success" if event.event_id == 4624 else "failure"
        logons.setdefault((event.host, account), {"success": [], "failure": []})[kind].append(event)
    for (host, account), account_events in logons.items():
        for success in account_events["success"]:
            preceding = [
                failure
                for failure in account_events["failure"]
                if 0 <= (success.event_time_utc - failure.event_time_utc).total_seconds() <= 600
            ]
            if len(preceding) >= 3:
                evidence = sorted([*preceding, success], key=lambda item: item.event_time_utc)
                findings.append(
                    _finding(
                        rule_id="socp-correlation-failures-followed-by-success",
                        title="Authentication Failures Followed by Successful Logon",
                        severity="high",
                        confidence=0.88,
                        description=(
                            f"{len(preceding)} failed logon(s) for {account} were followed by "
                            "a successful logon on the same host within ten minutes."
                        ),
                        host=host,
                        events=evidence,
                        tags=["attack.t1110", "attack.t1078"],
                        correlation=True,
                        fingerprint=account,
                    )
                )

    by_host: dict[str, list[NormalizedEvent]] = {}
    for event in events:
        by_host.setdefault(event.host, []).append(event)
    for host, host_events in by_host.items():
        powershell = [
            event
            for event in host_events
            if event.event_id in {1, 4103, 4104}
            and any(
                term in _text(event)
                for term in ("downloadstring", "invoke-webrequest", "frombase64string")
            )
        ]
        persistence = [
            event for event in host_events if event.event_id in {106, 140, 4698, 4702, 7045, 4697}
        ]
        for script_event in powershell:
            for persistence_event in persistence:
                elapsed = abs(
                    (persistence_event.event_time_utc - script_event.event_time_utc).total_seconds()
                )
                if elapsed <= 1800:
                    findings.append(
                        _finding(
                            rule_id="socp-correlation-powershell-persistence",
                            title="PowerShell Activity Followed by Persistence",
                            severity="critical",
                            confidence=0.92,
                            description="Suspicious PowerShell activity and task or service persistence occurred on the same host within thirty minutes.",
                            host=host,
                            events=[script_event, persistence_event],
                            tags=["attack.t1059.001", "attack.t1053.005"],
                            correlation=True,
                            fingerprint="host-persistence-sequence",
                        )
                    )
    return sorted(findings, key=lambda finding: finding.last_seen_utc, reverse=True)
