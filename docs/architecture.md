# SOC Prime — Architecture Specification

> **Notice:** "SOC Prime" is used here as an independent research and learning project working title. It is not affiliated with or endorsed by any commercial entity of the same name.

## Core Principle

```
COLLECT → NORMALIZE → STORE → DETECT → CORRELATE → CREATE THREAT CASE → AI INVESTIGATE → VERIFY EVIDENCE → GENERATE REPORT
```

- **Rules detect:** Deterministic evaluation of known indicators and stateful sequences.
- **Correlation connects:** Groups related events, alerts, and entities into a cohesive Threat Case.
- **AI investigates:** Generates hypotheses and queries read-only tools to analyze context.
- **Code verifies:** Field-level matching validates every factual claim against immutable stored events.
- **Humans authorize response:** AI recommendations are never executed automatically; response actions require human approval.

## Operating Modes

1. **Mode 1 — Native Windows Live Monitoring:**
   - The FastAPI backend, SQLite database, Vite dashboard, and PowerShell sensor run on one physical Windows 10/11 machine.
   - The sensor reads available Windows Event Log channels as `NT AUTHORITY\LOCAL SERVICE`, sends raw XML over pinned HTTPS to `127.0.0.1:8001`, and advances per-channel checkpoints only after acknowledgement.
   - The backend binds to `127.0.0.1:8000`; the UI binds to `127.0.0.1:5173` and receives live updates over SSE.
   - Sysmon network events and DNS Client events are collected only when their channels exist. Pktmon capture ingestion is not implemented.

2. **Mode 2 — Upload & Analyze:**
   - User uploads `.evtx`, `.json`/`.jsonl`, or defined-schema `.csv` files.
   - Isolated parsing pipeline extracts events without code execution.
   - Feeds the identical normalization, deduplication, storage, detection, and correlation engines as live monitoring.

## System Topology

| Node | Components | Network Exposure |
|---|---|---|
| **Windows workstation** | FastAPI backend, SQLite DB, React/Vite dashboard, PowerShell sensor | API/UI/listener bound to loopback; sensor scheduled task runs as `LOCAL SERVICE`. |
| **Optional isolated lab VM** | Existing lab scripts and test scenarios | Not required for the native Windows deployment. |

## Subsystem Interfaces

- **EventStore:** Abstract interface (`add`, `get`, `search`, `iter_time_range`, `count`) implemented by `SqliteEventStore`.
- **Detection Engine:** Single-event Sigma rules and YAML-defined stateful rules (thresholds, distinct counts, sequences, cooldowns).
- **Threat Case Engine:** Aggregates findings, resolves entities (keyed by SID and host), and creates immutable evidence snapshots.
- **LLM Provider:** Common contract supporting Ollama (local) and Gemini SDK with structured output validation.
- **Claim Verification:** Re-reads stored event by `event_uid` and validates cited fields verbatim before presenting findings to analysts.


---

## Native Windows One-Click Startup

`RUN-SOC-PRIME.bat` invokes a PowerShell process-scoped bootstrap. It creates a private local
configuration and TLS certificate, installs Python and UI dependencies into the project-local
environment (global execution policy and firewall settings remain unchanged), runs migrations,
starts the API and UI on loopback, and elevates once to install the collector scheduled task.
It registers a limited current-user logon task to start and supervise the local stack, with
bounded task restarts and no administrative privileges.
The collector listener uses loopback HTTPS with a SHA-256 certificate pin; the bearer token is
protected with DPAPI for the `LOCAL SERVICE` task identity.
