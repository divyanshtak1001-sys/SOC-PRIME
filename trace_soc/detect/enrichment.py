"""Deterministic entity extraction and plain-language finding enrichment.

Provides a single source of truth shared across Findings, Alerts, Attack Graph,
Live Monitoring, and Reports so every module presents consistent entities,
explanations, and evidence references without fabricating unrecorded facts.
"""

from __future__ import annotations

import re
from typing import Any

from trace_soc.detect.engine import DetectionFinding
from trace_soc.schema import CompactEvent, NormalizedEvent

EVENT_ID_LABELS: dict[int, str] = {
    1: "Sysmon process creation",
    3: "Sysmon network connection",
    7: "Sysmon image loaded",
    8: "Sysmon remote thread",
    10: "Sysmon process access",
    11: "Sysmon file created",
    13: "Sysmon registry modification",
    15: "Sysmon file stream hash",
    22: "Sysmon DNS query",
    23: "Sysmon file delete",
    26: "Sysmon file delete detected",
    104: "System event log cleared",
    106: "Scheduled task registered",
    140: "Scheduled task updated",
    1102: "Security audit log cleared",
    1116: "Windows Defender malware detected",
    1117: "Windows Defender remediation action",
    4103: "PowerShell module execution",
    4104: "PowerShell script block execution",
    4624: "Successful account logon",
    4625: "Failed account logon",
    4634: "Account logoff",
    4648: "Logon using explicit credentials",
    4657: "Registry value modified",
    4663: "Object access attempt",
    4672: "Special privileges assigned to logon",
    4688: "Process created",
    4689: "Process exited",
    4697: "Service installed in system",
    4698: "Scheduled task created",
    4699: "Scheduled task deleted",
    4702: "Scheduled task updated",
    4719: "System audit policy changed",
    4720: "User account created",
    4728: "Member added to global security group",
    4732: "Member added to local security group",
    7045: "New Windows service installed",
}

_HASH_PAIR_RE = re.compile(r"\b(SHA256|SHA1|MD5|IMPHASH)=([A-Fa-f0-9]{16,128})\b")
_PLAIN_HASH_RE = re.compile(r"\b([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")

_RULE_EXPLANATIONS: dict[str, dict[str, str]] = {
    "socp-log-cleared": {
        "why": (
            "Clearing Windows Security or System logs removes audit history and is commonly "
            "used to hide attacker activity or unauthorized administrative changes."
        ),
        "action": (
            "Confirm whether this log clear was part of authorized maintenance and inspect "
            "events immediately preceding the clear timestamp on the affected host."
        ),
    },
    "socp-powershell-encoded": {
        "why": (
            "Encoded or Base64-decoded PowerShell commands are frequently used to obscure "
            "script intent and bypass basic command-line monitoring."
        ),
        "action": (
            "Review the full command line and script block text, decode the Base64 payload "
            "in a safe viewer, and verify the parent process and user account."
        ),
    },
    "socp-powershell-download-execute": {
        "why": (
            "Downloading remote content and immediately executing it in memory is a common "
            "staging technique for malware and post-exploitation tools."
        ),
        "action": (
            "Inspect the target URL, domain, or IP address contacted by PowerShell, check "
            "any child processes spawned, and isolate the host if unauthorized."
        ),
    },
    "socp-scheduled-task-created": {
        "why": (
            "Scheduled tasks allow programs or scripts to run automatically on a schedule or "
            "at startup, making them a common persistence mechanism."
        ),
        "action": (
            "Inspect the scheduled task name, trigger, and action binary/arguments to verify "
            "whether it belongs to legitimate software or unauthorized persistence."
        ),
    },
    "socp-service-installed": {
        "why": (
            "Installing a new Windows service registers code that can execute with elevated "
            "SYSTEM privileges and survive reboots."
        ),
        "action": (
            "Verify the service name, executable path, and signing status, and confirm who "
            "initiated the installation."
        ),
    },
    "socp-defender-threat-detected": {
        "why": (
            "Microsoft Defender identified potentially malicious or unwanted software on the "
            "endpoint, indicating either an attempted execution or resident threat."
        ),
        "action": (
            "Confirm whether Defender successfully quarantined or removed the threat and check "
            "for related process creation, file writes, or network connections."
        ),
    },
    "socp-audit-policy-changed": {
        "why": (
            "Modifying Windows audit policies can disable security logging for logons, "
            "process creation, or privilege use, reducing visibility into future attacks."
        ),
        "action": (
            "Verify that the audit policy change was authorized and ensure critical logging "
            "categories remain enabled."
        ),
    },
    "socp-correlation-auth-failures": {
        "why": (
            "Repeated failed sign-in attempts in a short period can indicate password guessing, "
            "brute-force attempts, or a misconfigured service using stale credentials."
        ),
        "action": (
            "Check the source IP address and target account, verify whether any logon succeeded "
            "afterward, and block or lock out unauthorized sources."
        ),
    },
    "socp-correlation-failures-followed-by-success": {
        "why": (
            "Multiple failed sign-ins followed closely by a successful logon for the same "
            "account may mean an attacker guessed or obtained valid credentials."
        ),
        "action": (
            "Confirm with the account owner whether they performed the logon, inspect post-logon "
            "process and privilege events, and reset credentials if unauthorized."
        ),
    },
    "socp-correlation-powershell-persistence": {
        "why": (
            "Suspicious PowerShell execution followed quickly by a new scheduled task or "
            "service strongly suggests automated staging and persistence on the host."
        ),
        "action": (
            "Treat this as high priority: inspect both the PowerShell script/command and the "
            "newly registered task or service, and contain the host if unapproved."
        ),
    },
}


def _first_str(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned and cleaned != "-":
                return cleaned
        elif isinstance(value, (int, float)):
            return str(value)
    return None


def extract_hashes(data: dict[str, Any]) -> list[dict[str, str]]:
    """Extract normalized file hash dictionaries from canonical event data."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    raw_hashes = data.get("hashes")
    if isinstance(raw_hashes, str) and raw_hashes.strip():
        for algo, digest in _HASH_PAIR_RE.findall(raw_hashes):
            token = f"{algo.upper()}={digest.lower()}"
            if token not in seen:
                seen.add(token)
                found.append({"algorithm": algo.upper(), "value": digest.lower(), "label": token})
    for key, algo in (("sha256", "SHA256"), ("sha1", "SHA1"), ("md5", "MD5"), ("file_hash", "HASH")):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            digest = val.strip().lower()
            token = f"{algo}={digest}"
            if token not in seen:
                seen.add(token)
                found.append({"algorithm": algo, "value": digest, "label": token})
    if not found and isinstance(raw_hashes, str):
        for digest in _PLAIN_HASH_RE.findall(raw_hashes):
            algo = "SHA256" if len(digest) == 64 else "SHA1" if len(digest) == 40 else "MD5"
            token = f"{algo}={digest.lower()}"
            if token not in seen:
                seen.add(token)
                found.append({"algorithm": algo, "value": digest.lower(), "label": token})
    return found


def format_network_summary(data: dict[str, Any]) -> str | None:
    """Format observed network source/destination indicators without inventing missing fields."""
    src = _first_str(data, "source_ip", "source_ip_address", "source_address", "src_ip", "ip_address")
    dst = _first_str(data, "destination_ip", "destination_ip_address", "destination_address", "dest_ip")
    if not src and not dst:
        return None
    src_port = _first_str(data, "source_port", "src_port")
    dst_port = _first_str(data, "destination_port", "dest_port", "dst_port")
    proto = _first_str(data, "protocol", "protocol_name")
    left = f"{src}{f':{src_port}' if src_port else ''}" if src else "—"
    right = f"{dst}{f':{dst_port}' if dst_port else ''}" if dst else "—"
    return f"{left} -> {right}{f' ({proto})' if proto else ''}"


def extract_event_entities(event: NormalizedEvent) -> dict[str, Any]:
    """Extract structured endpoint, process, identity, file, hash, and network entities."""
    data = event.data or {}
    user = _first_str(
        data,
        "target_user_name",
        "subject_user_name",
        "user",
        "account_name",
        "target_account",
    )
    if user and user.upper() in {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"} and data.get("target_user_name"):
        # Prefer non-SYSTEM target if subject was SYSTEM
        alt = _first_str(data, "target_user_name")
        if alt:
            user = alt

    process = _first_str(data, "image", "process_name", "new_process_name")
    parent_process = _first_str(data, "parent_image", "parent_process_name")
    command_line = _first_str(data, "command_line", "process_command_line")
    parent_command_line = _first_str(data, "parent_command_line")
    file_path = _first_str(data, "target_filename", "file_path", "target_file_name", "path")
    registry_key = _first_str(data, "target_object", "object_name", "registry_key")
    source_ip = _first_str(data, "source_ip", "source_ip_address", "source_address", "src_ip", "ip_address")
    source_port = _first_str(data, "source_port", "src_port")
    destination_ip = _first_str(data, "destination_ip", "destination_ip_address", "destination_address", "dest_ip")
    destination_port = _first_str(data, "destination_port", "dest_port", "dst_port")
    protocol = _first_str(data, "protocol", "protocol_name")
    domain = _first_str(data, "query_name", "query_name_full", "domain_name")
    dns_results = _first_str(data, "query_results")
    service_name = _first_str(data, "service_name")
    task_name = _first_str(data, "task_name")
    threat_name = _first_str(data, "threat_name", "threat_id")
    script_text = _first_str(data, "script_block_text")
    hashes = extract_hashes(data)
    network_summary = format_network_summary(data)
    message = _first_str(data, "message")

    return {
        "user": user,
        "sid": event.sid,
        "process": process,
        "parent_process": parent_process,
        "command_line": command_line,
        "parent_command_line": parent_command_line,
        "file_path": file_path,
        "hashes": hashes,
        "registry_key": registry_key,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol,
        "domain": domain,
        "dns_results": dns_results,
        "service_name": service_name,
        "task_name": task_name,
        "threat_name": threat_name,
        "script_excerpt": (script_text[:240] + "…") if script_text and len(script_text) > 240 else script_text,
        "network_summary": network_summary,
        "message": message,
    }


def summarize_event_short(event: NormalizedEvent, entities: dict[str, Any] | None = None) -> str:
    """Build a concise, human-readable 1-line description for an event row."""
    ent = entities or extract_event_entities(event)
    base = EVENT_ID_LABELS.get(event.event_id, f"Windows Event ID {event.event_id}")
    details: list[str] = []
    if ent.get("process"):
        proc_short = str(ent["process"]).rsplit("\\", 1)[-1]
        details.append(f"process {proc_short}")
    if ent.get("user"):
        details.append(f"user {ent['user']}")
    if ent.get("service_name"):
        details.append(f"service '{ent['service_name']}'")
    if ent.get("task_name"):
        details.append(f"task '{ent['task_name']}'")
    if ent.get("threat_name"):
        details.append(f"threat '{ent['threat_name']}'")
    if ent.get("domain"):
        details.append(f"DNS {ent['domain']}")
    if ent.get("network_summary"):
        details.append(str(ent["network_summary"]))
    elif ent.get("file_path"):
        details.append(f"file {str(ent['file_path']).rsplit('\\', 1)[-1]}")
    if details:
        return f"{base}: {', '.join(details[:3])}"
    if ent.get("message"):
        msg = str(ent["message"]).splitlines()[0].strip()
        return f"{base}: {msg[:120]}"
    return f"{base} on {event.host} ({event.channel})"


def to_compact_event(event: NormalizedEvent) -> CompactEvent:
    """Project a NormalizedEvent into a lightweight CompactEvent without raw XML."""
    ent = extract_event_entities(event)
    preview: dict[str, Any] = {}
    for key in (
        "target_user_name",
        "subject_user_name",
        "image",
        "process_name",
        "parent_image",
        "command_line",
        "source_ip",
        "destination_ip",
        "destination_port",
        "query_name",
        "service_name",
        "task_name",
        "threat_name",
        "target_filename",
        "target_object",
    ):
        val = event.data.get(key)
        if val not in (None, "", "-"):
            preview[key] = str(val)[:240] if isinstance(val, str) else val

    return CompactEvent(
        event_uid=event.event_uid,
        event_time_utc=event.event_time_utc,
        ingested_at_utc=event.ingested_at_utc,
        source=event.source,
        host=event.host,
        channel=event.channel,
        provider=event.provider,
        event_id=event.event_id,
        record_id=event.record_id,
        sid=event.sid,
        logon_type=event.logon_type,
        truncated=event.truncated,
        ingest_batch_id=event.ingest_batch_id,
        short_description=summarize_event_short(event, ent),
        user=ent.get("user"),
        process=ent.get("process"),
        parent_process=ent.get("parent_process"),
        network_summary=ent.get("network_summary"),
        domain=ent.get("domain"),
        file_hash=ent["hashes"][0]["label"] if ent.get("hashes") else None,
        data_preview=preview,
    )


def format_mitre_techniques(tags: list[str]) -> list[str]:
    """Extract normalized ATT&CK technique IDs (e.g., T1059.001) from Sigma tags."""
    techniques: list[str] = []
    for tag in tags:
        upper = tag.strip().upper()
        if upper.startswith("ATTACK.T"):
            techniques.append(upper.removeprefix("ATTACK."))
        elif re.fullmatch(r"T\d{4}(?:\.\d{3})?", upper):
            techniques.append(upper)
    return sorted(set(techniques))


def explain_finding(
    finding: DetectionFinding,
    evidence_events: list[NormalizedEvent],
    *,
    related_finding_uids: list[str] | None = None,
) -> dict[str, Any]:
    """Produce plain-language explanations, affected entities, and structured evidence."""
    entities_list = [extract_event_entities(ev) for ev in evidence_events]
    users = sorted({str(e["user"]) for e in entities_list if e.get("user")})
    processes = sorted({str(e["process"]) for e in entities_list if e.get("process")})
    parent_processes = sorted({str(e["parent_process"]) for e in entities_list if e.get("parent_process")})
    ips = sorted(
        {
            str(ip)
            for e in entities_list
            for ip in (e.get("source_ip"), e.get("destination_ip"))
            if ip
        }
    )
    domains = sorted({str(e["domain"]) for e in entities_list if e.get("domain")})
    services = sorted({str(e["service_name"]) for e in entities_list if e.get("service_name")})
    tasks = sorted({str(e["task_name"]) for e in entities_list if e.get("task_name")})

    rule_meta = _RULE_EXPLANATIONS.get(finding.rule_id, {})
    why_it_matters = rule_meta.get(
        "why",
        f"This deterministic rule ({finding.rule_id}) matched stored Windows telemetry and warrants analyst verification.",
    )
    recommended_next_step = rule_meta.get(
        "action",
        "Inspect the supporting event records, confirm whether the activity was authorized, and preserve host evidence.",
    )

    # Build a grounded "what happened" sentence using only observed fields
    subject_parts: list[str] = [f"On host '{finding.host}'"]
    if users:
        subject_parts.append(f"involving account {', '.join(users[:2])}")
    if processes:
        short_procs = [p.rsplit("\\", 1)[-1] for p in processes[:2]]
        subject_parts.append(f"using process {', '.join(short_procs)}")
    if services:
        subject_parts.append(f"(service {', '.join(services[:2])})")
    if tasks:
        subject_parts.append(f"(task {', '.join(tasks[:2])})")
    if ips:
        subject_parts.append(f"with network IP {', '.join(ips[:2])}")
    if domains:
        subject_parts.append(f"querying {', '.join(domains[:2])}")

    context_prefix = " ".join(subject_parts)
    what_happened = (
        f"{context_prefix}, SOC Prime observed {len(finding.event_uids)} stored event(s): "
        f"{finding.description}"
    )

    conf_pct = round(finding.confidence * 100)
    if finding.correlation:
        confidence_explanation = (
            f"{conf_pct}% — Multi-event deterministic correlation across {len(finding.event_uids)} "
            f"stored events on the same host within the rule's time window."
        )
    else:
        confidence_explanation = (
            f"{conf_pct}% — Direct deterministic match against Sigma rule '{finding.rule_id}' "
            f"on {len(finding.event_uids)} stored event(s); benign administrative usage is still possible."
        )

    recommendations = [recommended_next_step]
    if users:
        recommendations.append(
            f"Verify account '{users[0]}' activity around {finding.first_seen_utc.strftime('%Y-%m-%d %H:%M UTC')}."
        )
    if ips:
        recommendations.append(f"Check reputation and authorization for observed IP address(es): {', '.join(ips[:3])}.")
    elif parent_processes:
        recommendations.append(
            f"Trace parent process execution chain starting from {parent_processes[0].rsplit('\\', 1)[-1]}."
        )
    else:
        recommendations.append("Preserve the cited raw event records before taking containment actions.")

    evidence_items: list[dict[str, Any]] = []
    for ev, ent in zip(evidence_events, entities_list, strict=False):
        evidence_items.append(
            {
                "event_uid": ev.event_uid,
                "event_id": ev.event_id,
                "record_id": ev.record_id,
                "event_time_utc": ev.event_time_utc.isoformat(),
                "host": ev.host,
                "provider": ev.provider,
                "channel": ev.channel,
                "sid": ev.sid,
                "user": ent.get("user"),
                "process": ent.get("process"),
                "parent_process": ent.get("parent_process"),
                "command_line": ent.get("command_line"),
                "network_summary": ent.get("network_summary"),
                "source_ip": ent.get("source_ip"),
                "destination_ip": ent.get("destination_ip"),
                "destination_port": ent.get("destination_port"),
                "domain": ent.get("domain"),
                "file_path": ent.get("file_path"),
                "hashes": ent.get("hashes", []),
                "registry_key": ent.get("registry_key"),
                "short_description": summarize_event_short(ev, ent),
            }
        )

    mitre = format_mitre_techniques(finding.tags)
    return {
        "plain_title": finding.title,
        "what_happened": what_happened,
        "why_it_matters": why_it_matters,
        "affected_system": {
            "host": finding.host,
            "user": users[0] if users else None,
            "process": processes[0] if processes else None,
            "users": users,
            "processes": processes,
        },
        "severity_label": finding.severity.capitalize(),
        "confidence_pct": conf_pct,
        "confidence_explanation": confidence_explanation,
        "recommended_next_step": recommended_next_step,
        "recommendations": recommendations,
        "mitre_techniques": mitre,
        "correlation_refs": [finding.rule_id] if finding.correlation else [],
        "related_finding_uids": related_finding_uids or [],
        "evidence": evidence_items,
    }
