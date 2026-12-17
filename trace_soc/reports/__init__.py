"""Professional, evidence-backed SOC Prime report builder and structured PDF exporter."""

from __future__ import annotations

import textwrap
from collections import defaultdict
from datetime import datetime
from typing import Any

from trace_soc.detect.engine import DetectionFinding
from trace_soc.detect.enrichment import (
    EVENT_ID_LABELS,
    explain_finding,
    extract_event_entities,
    format_mitre_techniques,
    summarize_event_short,
)
from trace_soc.schema import NormalizedEvent

_SEVERITY_RANK = {"informational": 1, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _severity_title(sev: str) -> str:
    return sev.strip().capitalize() if sev else "Informational"


def _iso(val: Any) -> str:
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val)


def build_structured_report(
    *,
    report_id: str,
    report_type: str,
    title: str,
    created_at: datetime,
    start: datetime,
    end: datetime,
    window_minutes: int,
    host: str | None,
    events: list[NormalizedEvent],
    findings: list[DetectionFinding],
    coverage: dict[str, Any],
    alert_rows: list[Any],
    case_rows: list[Any],
    case_id: str | None = None,
    finding_id: str | None = None,
    ai_hypotheses: list[str] | None = None,
) -> dict[str, Any]:
    """Build a complete, plain-language + analyst-grade structured security report."""
    # Filter findings if a specific finding_id or case_id was requested
    scoped_findings = list(findings)
    if finding_id:
        scoped_findings = [f for f in scoped_findings if f.alert_uid == finding_id or f.rule_id == finding_id]
    if case_id:
        target_case = next((c for c in case_rows if c.case_id == case_id), None)
        if target_case is not None:
            case_alert_ids = set(target_case.finding_ids_json)
            scoped_findings = [f for f in scoped_findings if f.alert_uid in case_alert_ids]

    # Deduplicate findings by alert_uid and sort highest severity / most recent first
    deduped_map: dict[str, DetectionFinding] = {}
    for f in scoped_findings:
        deduped_map.setdefault(f.alert_uid, f)
    ordered_findings = sorted(
        deduped_map.values(),
        key=lambda f: (_SEVERITY_RANK.get(f.severity.lower(), 0), f.confidence, f.last_seen_utc),
        reverse=True,
    )

    event_map = {ev.event_uid: ev for ev in events}
    alert_state_map = {row.alert_uid: row for row in alert_rows}

    # Build key findings (Section C)
    key_findings: list[dict[str, Any]] = []
    for f in ordered_findings[:500]:
        ev_list = [event_map[uid] for uid in f.event_uids if uid in event_map]
        related_uids = [
            other.alert_uid
            for other in ordered_findings
            if other.alert_uid != f.alert_uid
            and (other.host == f.host or set(other.event_uids).intersection(f.event_uids))
        ][:5]
        enriched = explain_finding(f, ev_list, related_finding_uids=related_uids)
        alert_row = alert_state_map.get(f.alert_uid)
        affected = enriched["affected_system"]
        key_findings.append(
            {
                "alert_uid": f.alert_uid,
                "rule_id": f.rule_id,
                "title": enriched["plain_title"],
                "what_happened": enriched["what_happened"],
                "why_it_matters": enriched["why_it_matters"],
                "affected_host": affected["host"],
                "affected_user": affected["user"],
                "affected_process": affected["process"],
                "severity": enriched["severity_label"],
                "severity_raw": f.severity.lower(),
                "confidence": f.confidence,
                "confidence_pct": enriched["confidence_pct"],
                "confidence_explanation": enriched["confidence_explanation"],
                "first_observed_utc": f.first_seen_utc.isoformat(),
                "last_observed_utc": f.last_seen_utc.isoformat(),
                "status": alert_row.status if alert_row is not None else "new",
                "verdict": alert_row.verdict if alert_row is not None else "unreviewed",
                "correlation": f.correlation,
                "mitre_techniques": enriched["mitre_techniques"],
                "supporting_evidence": enriched["evidence"],
                "recommended_action": enriched["recommended_next_step"],
                "recommendations": enriched["recommendations"],
                "related_finding_uids": related_uids,
            }
        )

    # Counts & indicators
    event_counts_by_channel: dict[str, int] = defaultdict(int)
    event_counts_by_id: dict[str, int] = defaultdict(int)
    hosts_observed: set[str] = set()
    for ev in events:
        event_counts_by_channel[ev.channel] += 1
        event_counts_by_id[str(ev.event_id)] += 1
        hosts_observed.add(ev.host)

    # Chronological Attack Timeline (Section D)
    referenced_uids = {uid for f in ordered_findings for uid in f.event_uids}
    priority_eids = {1, 3, 11, 13, 22, 104, 106, 140, 1102, 1116, 1117, 4103, 4104, 4624, 4625, 4648, 4688, 4697, 4698, 4702, 4719, 7045}
    if report_type == "timeline":
        timeline_candidates = sorted(events, key=lambda e: e.event_time_utc)
    else:
        prioritized = [e for e in events if e.event_uid in referenced_uids or e.event_id in priority_eids]
        if not prioritized:
            prioritized = list(events)
        timeline_candidates = sorted(prioritized, key=lambda e: e.event_time_utc)

    attack_timeline: list[dict[str, Any]] = []
    for ev in timeline_candidates[:200]:
        ent = extract_event_entities(ev)
        related_entities: list[str] = []
        if ent.get("user"):
            related_entities.append(f"user:{ent['user']}")
        if ent.get("process"):
            related_entities.append(f"process:{str(ent['process']).rsplit('\\', 1)[-1]}")
        if ent.get("network_summary"):
            related_entities.append(f"net:{ent['network_summary']}")
        if ent.get("domain"):
            related_entities.append(f"dns:{ent['domain']}")
        if ent.get("service_name"):
            related_entities.append(f"service:{ent['service_name']}")
        if ent.get("task_name"):
            related_entities.append(f"task:{ent['task_name']}")

        attack_timeline.append(
            {
                "event_time_utc": ev.event_time_utc.isoformat(),
                "event_uid": ev.event_uid,
                "event_id": ev.event_id,
                "event_label": EVENT_ID_LABELS.get(ev.event_id, f"Event {ev.event_id}"),
                "record_id": ev.record_id,
                "host": ev.host,
                "provider": ev.provider or "unknown",
                "channel": ev.channel,
                "source": ev.source,
                "related_entities": related_entities,
                "summary": summarize_event_short(ev, ent),
                "flagged_by_finding": ev.event_uid in referenced_uids,
            }
        )

    # Technical Evidence (Section G)
    process_indicators: list[dict[str, Any]] = []
    network_indicators: list[dict[str, Any]] = []
    file_hash_indicators: list[dict[str, Any]] = []
    seen_proc: set[tuple[str, str, str]] = set()
    seen_net: set[tuple[str, str, str, str]] = set()
    seen_file: set[tuple[str, str]] = set()

    evidence_events_for_tech = [event_map[uid] for uid in sorted(referenced_uids) if uid in event_map]
    if not evidence_events_for_tech:
        evidence_events_for_tech = timeline_candidates[:100]

    for ev in evidence_events_for_tech[:300]:
        ent = extract_event_entities(ev)
        if ent.get("process"):
            pkey = (ev.host, str(ent["process"]), str(ent.get("command_line") or ""))
            if pkey not in seen_proc:
                seen_proc.add(pkey)
                process_indicators.append(
                    {
                        "host": ev.host,
                        "process": ent["process"],
                        "parent_process": ent.get("parent_process"),
                        "command_line": ent.get("command_line"),
                        "user": ent.get("user"),
                        "event_uid": ev.event_uid,
                    }
                )
        if ent.get("source_ip") or ent.get("destination_ip") or ent.get("domain"):
            nkey = (
                ev.host,
                str(ent.get("source_ip") or ""),
                str(ent.get("destination_ip") or ""),
                str(ent.get("domain") or ""),
            )
            if nkey not in seen_net:
                seen_net.add(nkey)
                network_indicators.append(
                    {
                        "host": ev.host,
                        "source_ip": ent.get("source_ip"),
                        "destination_ip": ent.get("destination_ip"),
                        "destination_port": ent.get("destination_port"),
                        "protocol": ent.get("protocol"),
                        "domain": ent.get("domain"),
                        "event_uid": ev.event_uid,
                    }
                )
        if ent.get("file_path") or ent.get("hashes"):
            fkey = (ev.host, str(ent.get("file_path") or ""))
            if fkey not in seen_file:
                seen_file.add(fkey)
                file_hash_indicators.append(
                    {
                        "host": ev.host,
                        "file_path": ent.get("file_path"),
                        "hashes": ent.get("hashes", []),
                        "event_uid": ev.event_uid,
                    }
                )

    rule_match_counts: dict[str, dict[str, Any]] = {}
    for f in ordered_findings:
        entry = rule_match_counts.setdefault(
            f.rule_id,
            {"rule_id": f.rule_id, "title": f.title, "severity": _severity_title(f.severity), "match_count": 0},
        )
        entry["match_count"] += 1

    all_mitre = sorted({t for f in ordered_findings for t in format_mitre_techniques(f.tags)})

    event_references = [
        {
            "event_uid": ev.event_uid,
            "record_id": ev.record_id,
            "event_id": ev.event_id,
            "event_time_utc": ev.event_time_utc.isoformat(),
            "host": ev.host,
            "provider": ev.provider or "unknown",
            "channel": ev.channel,
            "raw_sha256": ev.raw_sha256,
        }
        for ev in evidence_events_for_tech[:250]
    ]

    # Severity & Executive Summary (Section A & B)
    highest_sev_raw = max(
        (f.severity.lower() for f in ordered_findings),
        key=lambda s: _SEVERITY_RANK.get(s, 0),
        default="informational",
    )
    highest_sev = _severity_title(highest_sev_raw)
    evaluated_count = int(coverage.get("evaluated_events", len(events)))
    eligible_count = int(coverage.get("total_eligible_events", len(events)))
    observed_channels = list(coverage.get("observed_channels", sorted(event_counts_by_channel)))
    configured_channels = list(coverage.get("configured_channels", []))
    missing_channels = list(coverage.get("channels_without_events", []))
    unavailable_channels = list(coverage.get("unavailable_channels", []))
    truncated = bool(coverage.get("truncated", False))
    exec_status = str(coverage.get("execution_status", "complete"))

    monitored_host_label = host if host else (", ".join(sorted(hosts_observed)) if hosts_observed else "All monitored hosts")
    concern_identified = any(f.severity.lower() in {"critical", "high", "medium"} for f in ordered_findings)

    if ordered_findings:
        attention_items = [
            f"[{kf['severity']}] {kf['title']} on {kf['affected_host']}: {kf['recommended_action']}"
            for kf in key_findings[:5]
        ]
        overall_assessment = (
            f"{highest_sev}-severity activity was identified across {len(ordered_findings)} deterministic "
            f"finding(s) involving {len(referenced_uids)} stored event(s). Analyst triage is recommended "
            f"for the prioritized actions below."
        )
    elif evaluated_count == 0:
        attention_items = [
            "Verify endpoint collector connectivity and ensure Windows event forwarding is active for the selected window."
        ]
        overall_assessment = (
            "No stored telemetry was available in the selected investigation period. "
            "Security posture cannot be verified from empty telemetry."
        )
    else:
        attention_items = (
            [f"Verify missing or silent telemetry channels: {', '.join(missing_channels)}."]
            if missing_channels
            else ["Continue routine monitoring; no deterministic Sigma or correlation rule triggered."]
        )
        overall_assessment = (
            f"Evaluated {evaluated_count:,} stored event(s) with zero deterministic rule matches. "
            f"Note that absence of rule matches does not prove the environment is threat-free."
        )

    executive_summary = {
        "what_was_investigated": (
            f"Evaluated {evaluated_count:,} of {eligible_count:,} eligible Windows security event(s) "
            f"for {monitored_host_label} covering {start.strftime('%Y-%m-%d %H:%M UTC')} to "
            f"{end.strftime('%Y-%m-%d %H:%M UTC')} across {len(observed_channels)} observed channel(s)."
        ),
        "what_was_observed": (
            f"Observed {len(ordered_findings)} deterministic finding(s), {len(alert_rows)} persisted "
            f"alert(s), and {len(case_rows)} threat case(s). Top channels: "
            + (", ".join(f"{ch} ({cnt})" for ch, cnt in sorted(event_counts_by_channel.items(), key=lambda x: -x[1])[:4]) or "none")
            + "."
        ),
        "significant_concern_identified": concern_identified,
        "significant_concern_summary": (
            f"Yes — {highest_sev}-severity deterministic detections were observed and require review."
            if concern_identified
            else "No high or critical deterministic security detections were triggered in the evaluated events."
        ),
        "what_requires_attention": attention_items,
        "overall_assessment": overall_assessment,
    }

    investigation_scope = {
        "report_id": report_id,
        "report_type": report_type,
        "generated_at_utc": created_at.isoformat(),
        "period_start_utc": start.isoformat(),
        "period_end_utc": end.isoformat(),
        "window_minutes": window_minutes,
        "monitored_host": monitored_host_label,
        "data_sources_examined": sorted(set(observed_channels) | set(configured_channels)),
        "observed_channels": observed_channels,
        "events_evaluated": evaluated_count,
        "total_eligible_events": eligible_count,
        "findings_count": len(ordered_findings),
        "alerts_count": len(alert_rows),
        "threat_cases_count": len(case_rows),
    }

    # Risk Assessment (Section E)
    confirmed_observations: list[str] = []
    if events:
        confirmed_observations.append(
            f"{len(events)} normalized Windows event record(s) were verified with SHA-256 integrity hashes across host(s): {monitored_host_label}."
        )
    for kf in key_findings[:6]:
        if not kf["correlation"]:
            confirmed_observations.append(
                f"Direct event match ({kf['rule_id']}): {kf['what_happened']}"
            )
    suspicious_behavior = [
        f"[{kf['severity']}] {kf['title']} on {kf['affected_host']} ({len(kf['supporting_evidence'])} linked event(s), {kf['confidence_pct']}% confidence)."
        for kf in key_findings[:8]
    ]
    unverified_conclusions = [
        "Whether observed administrative actions (PowerShell, scheduled tasks, or new services) were authorized by IT operations until confirmed by an analyst.",
        "Endpoint activity outside the observed Windows event channels or outside the selected investigation window.",
    ]
    if missing_channels:
        unverified_conclusions.append(
            f"Telemetry from silent configured channels ({', '.join(missing_channels)}) could not be confirmed."
        )

    risk_assessment = {
        "overall_risk_level": highest_sev,
        "potential_impact": (
            "If the observed high/critical activity is unauthorized, an adversary could gain script execution, "
            "persistent access via services or scheduled tasks, or conceal tracks via log tampering."
            if concern_identified
            else "No high-impact deterministic pattern matched in evaluated logs; residual risk remains in unmonitored channels or novel techniques."
        ),
        "confirmed_observations": confirmed_observations or ["No events were observed in the selected scope."],
        "suspicious_behavior": suspicious_behavior or ["None detected by checked-in Sigma or correlation rules."],
        "ai_generated_hypotheses": ai_hypotheses or [],
        "unverified_conclusions": unverified_conclusions,
    }

    # Prioritized Recommended Actions (Section F)
    recommended_actions: list[dict[str, Any]] = []
    seen_actions: set[str] = set()
    for kf in key_findings:
        act = kf["recommended_action"]
        if act in seen_actions:
            continue
        seen_actions.add(act)
        prio = (
            "Immediate (P1)"
            if kf["severity_raw"] in {"critical", "high"}
            else "Short-term (P2)"
            if kf["severity_raw"] == "medium"
            else "Routine (P3)"
        )
        recommended_actions.append(
            {
                "priority": prio,
                "action": act,
                "why_it_matters": kf["why_it_matters"],
                "expected_outcome": f"Confirms legitimacy or scopes containment for {kf['title']} on {kf['affected_host']}.",
                "related_finding_uid": kf["alert_uid"],
            }
        )
        if len(recommended_actions) >= 8:
            break
    if missing_channels or unavailable_channels:
        ch_list = sorted(set(missing_channels) | set(unavailable_channels))
        recommended_actions.append(
            {
                "priority": "Short-term (P2)",
                "action": f"Verify collector health and Windows event logging on silent/unavailable channels: {', '.join(ch_list)}.",
                "why_it_matters": "Detection rules cannot fire if expected Windows channels do not forward telemetry.",
                "expected_outcome": "Restores complete visibility across all configured security channels.",
                "related_finding_uid": None,
            }
        )
    if not recommended_actions:
        recommended_actions.append(
            {
                "priority": "Routine (P3)",
                "action": "Maintain continuous collector monitoring and periodically verify channel checkpoints in Live Monitoring.",
                "why_it_matters": "Ensures telemetry gaps or tamper notices are caught quickly.",
                "expected_outcome": "Sustained endpoint visibility with verified event provenance.",
                "related_finding_uid": None,
            }
        )

    # Limitations (Section H)
    limitations_list: list[str] = []
    if missing_channels:
        limitations_list.append(
            f"Missing event channels (no events observed in window): {', '.join(missing_channels)}."
        )
    if unavailable_channels:
        limitations_list.append(
            f"Unavailable telemetry reported by offline collector(s): {', '.join(unavailable_channels)}."
        )
    if truncated:
        skipped = int(coverage.get("skipped_events", 0))
        limitations_list.append(
            f"Incomplete evidence: evaluation capped at {evaluated_count:,} events; {skipped:,} eligible event(s) were skipped."
        )
    if exec_status != "complete":
        limitations_list.append(f"Detection execution status was '{exec_status}'.")
    if not ordered_findings:
        limitations_list.append("No deterministic rule matched; this is not proof that the host is safe.")
    limitations_list.append(
        "Unverified AI conclusions: deterministic rule matches and raw stored events are the sole source of truth; AI interpretations (if used elsewhere) remain unverified hypotheses."
    )

    limitations_detail = {
        "missing_event_channels": missing_channels,
        "unavailable_telemetry": unavailable_channels,
        "incomplete_evidence": truncated,
        "skipped_events": int(coverage.get("skipped_events", 0)),
        "failed_detection_execution": exec_status == "failed",
        "execution_status": exec_status,
        "unverified_ai_conclusions": ai_hypotheses or ["No AI hypotheses included in this deterministic report snapshot."],
        "disclosures": limitations_list,
    }

    evidence_count = len({uid for f in ordered_findings for uid in f.event_uids})
    return {
        "schema_version": "2.0",
        "report_id": report_id,
        "report_type": report_type,
        "title": title,
        "created_at_utc": created_at.isoformat(),
        "start_time_utc": start.isoformat(),
        "end_time_utc": end.isoformat(),
        "summary": executive_summary["overall_assessment"],
        "executive_summary": executive_summary,
        "investigation_scope": investigation_scope,
        "key_findings": key_findings,
        "attack_timeline": attack_timeline,
        "risk_assessment": risk_assessment,
        "recommended_actions": recommended_actions,
        "technical_evidence": {
            "event_references": event_references,
            "process_indicators": process_indicators[:100],
            "network_indicators": network_indicators[:100],
            "file_and_hash_indicators": file_hash_indicators[:100],
            "related_detection_rules": list(rule_match_counts.values()),
            "mitre_attack_techniques": all_mitre,
        },
        "limitations_detail": limitations_detail,
        # Backward-compatible keys
        "evaluation": coverage,
        "findings": [f.model_dump(mode="json") for f in ordered_findings[:1000]],
        "evidence_count": evidence_count,
        "findings_count": len(ordered_findings),
        "evidence_refs": sorted({uid for f in ordered_findings for uid in f.event_uids}),
        "alerts": [
            {
                "alert_uid": row.alert_uid,
                "title": row.title,
                "status": row.status,
                "verdict": row.verdict,
                "severity": row.severity,
                "rule_id": row.rule_id,
                "host": row.host,
                "event_uids": row.event_uids_json,
            }
            for row in alert_rows
        ],
        "cases": [
            {
                "case_id": row.case_id,
                "classification": row.classification,
                "status": row.status,
                "severity": row.severity,
                "host": row.host,
                "finding_ids": row.finding_ids_json,
                "evidence_event_uids": row.evidence_uids_json,
            }
            for row in case_rows
        ],
        "timeline": attack_timeline,
        "event_counts_by_channel": dict(event_counts_by_channel),
        "event_counts_by_id": dict(event_counts_by_id),
        "recommendations": [item["action"] for item in recommended_actions],
        "limitations": limitations_list,
    }


def _pdf_escape(text: str) -> str:
    safe = text.replace("\r", " ").replace("\n", " ").encode("ascii", "replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _PdfBuilder:
    """Dependency-free structured multi-page PDF document layout engine."""

    PAGE_W = 612
    PAGE_H = 792
    MARGIN_L = 42
    MARGIN_R = 42
    MARGIN_TOP = 50
    MARGIN_BOT = 48

    def __init__(self, report_id: str, title: str) -> None:
        self.report_id = report_id
        self.title = title
        self.pages: list[list[str]] = []
        self.y = self.PAGE_H - self.MARGIN_TOP
        self._new_page()

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = self.PAGE_H - self.MARGIN_TOP
        # Running subtle top bar on continuation pages
        if len(self.pages) > 1:
            self._cmd("0.22 0.25 0.34 RG 0.5 w")
            self._cmd(f"{self.MARGIN_L} {self.PAGE_H - 34} m {self.PAGE_W - self.MARGIN_R} {self.PAGE_H - 34} l S")
            self._text(self.MARGIN_L, self.PAGE_H - 28, "F1", 8, f"SOC Prime Security Report  |  {self.report_id}", (0.45, 0.50, 0.60))
            self.y = self.PAGE_H - 52

    def _ensure(self, needed_pt: float) -> None:
        if self.y - needed_pt < self.MARGIN_BOT:
            self._new_page()

    def _cmd(self, s: str) -> None:
        self.pages[-1].append(s)

    def _text(self, x: float, y: float, font: str, size: float, text: str, rgb: tuple[float, float, float] = (0.10, 0.12, 0.18)) -> None:
        r, g, b = rgb
        self._cmd(f"BT /{font} {size:.1f} Tf {r:.2f} {g:.2f} {b:.2f} rg {x:.1f} {y:.1f} Td ({_pdf_escape(text)}) Tj ET")

    def banner(self, subtitle: str) -> None:
        self._cmd("0.09 0.11 0.17 rg")
        self._cmd(f"{self.MARGIN_L} {self.y - 44} {self.PAGE_W - self.MARGIN_L - self.MARGIN_R} 52 re f")
        self._text(self.MARGIN_L + 12, self.y - 12, "F2", 14, self.title[:82], (0.96, 0.97, 0.99))
        self._text(self.MARGIN_L + 12, self.y - 28, "F1", 9, subtitle[:105], (0.72, 0.74, 0.88))
        self.y -= 58

    def section(self, heading: str) -> None:
        self._ensure(36)
        self.y -= 6
        self._cmd("0.32 0.27 0.60 rg")
        self._cmd(f"{self.MARGIN_L} {self.y - 4} {self.PAGE_W - self.MARGIN_L - self.MARGIN_R} 1.2 re f")
        self._text(self.MARGIN_L, self.y + 2, "F2", 11.5, heading, (0.18, 0.15, 0.42))
        self.y -= 18

    def subheading(self, text: str) -> None:
        self._ensure(20)
        self._text(self.MARGIN_L, self.y, "F2", 9.5, text[:95], (0.15, 0.18, 0.26))
        self.y -= 13

    def paragraph(self, text: str, *, indent: int = 0, font: str = "F1", size: float = 9.0, width: int = 96) -> None:
        wrapped = textwrap.wrap(text, width=max(30, width - indent // 5), replace_whitespace=True) or [""]
        for line in wrapped:
            self._ensure(13)
            self._text(self.MARGIN_L + indent, self.y, font, size, line, (0.16, 0.19, 0.25))
            self.y -= 12

    def bullet(self, label: str, text: str) -> None:
        full = f"- {label}: {text}" if label else f"- {text}"
        self.paragraph(full, indent=8, width=92)

    def kv_rows(self, pairs: list[tuple[str, str]]) -> None:
        for key, val in pairs:
            wrapped = textwrap.wrap(val or "None", width=68, replace_whitespace=True) or ["None"]
            self._ensure(13 * len(wrapped) + 2)
            self._text(self.MARGIN_L + 4, self.y, "F2", 8.5, f"{key}:", (0.30, 0.34, 0.44))
            for idx, line in enumerate(wrapped):
                font = "F3" if key in {"Report ID", "Period Start", "Period End", "Generated"} else "F1"
                self._text(self.MARGIN_L + 135, self.y, font, 8.5, line, (0.12, 0.14, 0.20))
                self.y -= 12

    def table(self, headers: list[str], rows: list[list[str]], col_widths: list[int]) -> None:
        if not rows:
            self.paragraph("No records in this section.", indent=6)
            return
        total_w = self.PAGE_W - self.MARGIN_L - self.MARGIN_R
        # Header
        self._ensure(26)
        self._cmd("0.92 0.93 0.96 rg")
        self._cmd(f"{self.MARGIN_L} {self.y - 4} {total_w} 15 re f")
        x = float(self.MARGIN_L + 4)
        for h, w in zip(headers, col_widths, strict=False):
            self._text(x, self.y, "F2", 8.0, h[: max(4, w // 5)], (0.18, 0.20, 0.28))
            x += w
        self.y -= 16

        for row in rows:
            wrapped_cols = [
                textwrap.wrap(str(cell or "—"), width=max(8, int(w / 4.9)), replace_whitespace=True) or ["—"]
                for cell, w in zip(row, col_widths, strict=False)
            ]
            max_lines = max(len(c) for c in wrapped_cols)
            row_h = max_lines * 10.5 + 4
            self._ensure(row_h + 4)
            x = float(self.MARGIN_L + 4)
            for col_lines, w in zip(wrapped_cols, col_widths, strict=False):
                cy = self.y
                for line in col_lines:
                    self._text(x, cy, "F1", 7.8, line, (0.15, 0.18, 0.24))
                    cy -= 10.5
                x += w
            self.y -= row_h
            self._cmd("0.88 0.90 0.94 RG 0.4 w")
            self._cmd(f"{self.MARGIN_L} {self.y + 4} m {self.PAGE_W - self.MARGIN_R} {self.y + 4} l S")

    def build(self) -> bytes:
        total_pages = len(self.pages)
        objects: dict[int, bytes] = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
            5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
        }
        page_ids: list[int] = []
        for idx, cmds in enumerate(self.pages):
            page_num = idx + 1
            footer = [
                "0.78 0.80 0.86 RG 0.5 w",
                f"{self.MARGIN_L} 34 m {self.PAGE_W - self.MARGIN_R} 34 l S",
                f"BT /F1 7.5 Tf 0.45 0.48 0.56 rg {self.MARGIN_L} 22 Td ({_pdf_escape(f'SOC Prime Evidence-First Report | ID: {self.report_id}')}) Tj ET",
                f"BT /F1 7.5 Tf 0.45 0.48 0.56 rg {self.PAGE_W - self.MARGIN_R - 64} 22 Td (Page {page_num} of {total_pages}) Tj ET",
            ]
            stream_text = "\n".join([*cmds, *footer])
            stream = stream_text.encode("ascii", "replace")
            page_id = 6 + idx * 2
            content_id = page_id + 1
            page_ids.append(page_id)
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W} {self.PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
            objects[content_id] = f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[2] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

        pdf = bytearray(b"%PDF-1.4\n%SOCPrime\n")
        offsets = [0] * (max(objects) + 1)
        for object_id in range(1, max(objects) + 1):
            offsets[object_id] = len(pdf)
            pdf.extend(f"{object_id} 0 obj\n".encode("ascii"))
            pdf.extend(objects[object_id])
            pdf.extend(b"\nendobj\n")
        xref_offset = len(pdf)
        pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
        pdf.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        pdf.extend(
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        )
        return bytes(pdf)


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a clear, structured, multi-page security report PDF."""
    report_id = str(report.get("report_id", "unknown"))
    title = str(report.get("title", "SOC Prime Security Report"))
    scope = report.get("investigation_scope") or {}
    exec_sum = report.get("executive_summary") or {}
    key_findings = report.get("key_findings") or []
    timeline = report.get("attack_timeline") or report.get("timeline") or []
    risk = report.get("risk_assessment") or {}
    actions = report.get("recommended_actions") or []
    tech = report.get("technical_evidence") or {}
    limitations = report.get("limitations") or []

    pdf = _PdfBuilder(report_id=report_id, title=title)
    pdf.banner(
        f"Report ID: {report_id}  |  Type: {report.get('report_type', 'executive')}  |  Generated: {report.get('created_at_utc', '')}"
    )

    # A. Executive Summary
    pdf.section("A. Executive Summary")
    if exec_sum:
        pdf.bullet("What was investigated", str(exec_sum.get("what_was_investigated", "")))
        pdf.bullet("What was observed", str(exec_sum.get("what_was_observed", "")))
        pdf.bullet("Security concern", str(exec_sum.get("significant_concern_summary", "")))
        for item in exec_sum.get("what_requires_attention", []):
            pdf.bullet("Requires attention", str(item))
        pdf.bullet("Overall assessment", str(exec_sum.get("overall_assessment", "")))
    else:
        pdf.paragraph(str(report.get("summary", "")))

    # B. Investigation Scope
    pdf.section("B. Investigation Scope")
    pdf.kv_rows(
        [
            ("Report ID", report_id),
            ("Generated", str(scope.get("generated_at_utc", report.get("created_at_utc", "")))),
            ("Period Start", str(scope.get("period_start_utc", report.get("start_time_utc", "")))),
            ("Period End", str(scope.get("period_end_utc", report.get("end_time_utc", "")))),
            ("Monitored Host", str(scope.get("monitored_host", "All hosts"))),
            ("Data Sources", ", ".join(scope.get("data_sources_examined", [])) or "None observed"),
            ("Events Evaluated", f"{scope.get('events_evaluated', 0)} / {scope.get('total_eligible_events', 0)} eligible"),
            ("Findings / Alerts / Cases", f"{scope.get('findings_count', report.get('findings_count', 0))} findings, {scope.get('alerts_count', 0)} alerts, {scope.get('threat_cases_count', 0)} cases"),
        ]
    )

    # C. Key Findings
    pdf.section(f"C. Key Findings ({len(key_findings)})")
    if not key_findings:
        pdf.paragraph("No deterministic rule or correlation matched during this investigation window.")
    else:
        for idx, kf in enumerate(key_findings[:40], 1):
            pdf.subheading(f"{idx}. [{kf.get('severity', 'Info')}] {kf.get('title', 'Finding')}")
            pdf.kv_rows(
                [
                    ("What happened", str(kf.get("what_happened", ""))),
                    ("Why it matters", str(kf.get("why_it_matters", ""))),
                    ("Affected entity", f"Host: {kf.get('affected_host', '—')} | User: {kf.get('affected_user') or '—'} | Process: {kf.get('affected_process') or '—'}"),
                    ("Confidence", str(kf.get("confidence_explanation", f"{kf.get('confidence_pct', 0)}%"))),
                    ("Observed window", f"{kf.get('first_observed_utc', '')} to {kf.get('last_observed_utc', '')}"),
                    ("Evidence UIDs", ", ".join(str(e.get("event_uid", "")) for e in kf.get("supporting_evidence", [])[:6]) or "—"),
                    ("Recommended action", str(kf.get("recommended_action", ""))),
                ]
            )
            pdf.y -= 4

    # D. Attack Timeline
    pdf.section(f"D. Attack Timeline ({len(timeline)} events)")
    timeline_rows = [
        [
            str(ev.get("event_time_utc", ""))[:19].replace("T", " "),
            str(ev.get("event_id", "")),
            str(ev.get("host", "")),
            str(ev.get("channel", "")),
            str(ev.get("summary", ""))[:70],
        ]
        for ev in timeline[:60]
    ]
    pdf.table(
        ["Time (UTC)", "EID", "Host", "Channel", "Observed Activity"],
        timeline_rows,
        [92, 34, 82, 110, 206],
    )

    # E. Risk Assessment
    pdf.section("E. Risk Assessment")
    pdf.kv_rows([("Overall Risk Level", str(risk.get("overall_risk_level", "Informational"))), ("Potential Impact", str(risk.get("potential_impact", "")))])
    for obs in risk.get("confirmed_observations", []):
        pdf.bullet("Confirmed observation", str(obs))
    for susp in risk.get("suspicious_behavior", []):
        pdf.bullet("Suspicious behavior", str(susp))
    ai_hyps = risk.get("ai_generated_hypotheses") or []
    pdf.bullet("AI-generated hypotheses", "; ".join(str(h) for h in ai_hyps) if ai_hyps else "None (deterministic evidence only)")
    for unv in risk.get("unverified_conclusions", []):
        pdf.bullet("Unverified conclusion", str(unv))

    # F. Recommended Actions
    pdf.section("F. Recommended Actions")
    action_rows = [
        [
            str(act.get("priority", "P2")),
            str(act.get("action", "")),
            str(act.get("why_it_matters", "")),
            str(act.get("expected_outcome", "")),
        ]
        for act in actions[:20]
    ]
    pdf.table(
        ["Priority", "Action", "Why It Matters", "Expected Outcome"],
        action_rows,
        [72, 155, 150, 147],
    )

    # G. Technical Evidence
    pdf.section("G. Technical Evidence")
    rules = tech.get("related_detection_rules") or []
    mitre = tech.get("mitre_attack_techniques") or []
    if mitre:
        pdf.paragraph(f"Supported MITRE ATT&CK Techniques: {', '.join(mitre)}")
    if rules:
        pdf.table(
            ["Rule ID", "Rule Title", "Severity", "Matches"],
            [[r.get("rule_id", ""), r.get("title", ""), r.get("severity", ""), str(r.get("match_count", 0))] for r in rules],
            [150, 230, 74, 70],
        )
    ev_refs = tech.get("event_references") or []
    if ev_refs:
        pdf.subheading("Referenced Event Provenance (sample)")
        pdf.table(
            ["Event UID", "EID", "Record ID", "Channel", "Provider"],
            [
                [r.get("event_uid", ""), str(r.get("event_id", "")), str(r.get("record_id", "")), r.get("channel", ""), r.get("provider", "")]
                for r in ev_refs[:30]
            ],
            [170, 36, 56, 130, 132],
        )

    # H. Limitations
    pdf.section("H. Limitations & Disclaimers")
    if not limitations:
        pdf.paragraph("No telemetry limitations reported.")
    else:
        for lim in limitations:
            pdf.bullet("", str(lim))

    return pdf.build()
