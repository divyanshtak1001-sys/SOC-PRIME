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

1. **Mode 1 — Live Windows Monitoring:**
   - Dedicated Windows 11 lab VM generates audit logs and Sysmon telemetry.
   - PowerShell collector retrieves events above a persisted checkpoint and forwards raw XML via HTTP(S) to the host backend.
   - Backend normalizes, deduplicates, stores in SQLite (WAL mode), and runs detection.

2. **Mode 2 — Upload & Analyze:**
   - User uploads `.evtx`, `.json`/`.jsonl`, or defined-schema `.csv` files.
   - Isolated parsing pipeline extracts events without code execution.
   - Feeds the identical normalization, deduplication, storage, detection, and correlation engines as live monitoring.

## System Topology

| Node | Components | Network Exposure |
|---|---|---|
| **Host System** | FastAPI backend (`api/`), SQLite DB, LLM layer (`trace_soc/llm`), Next.js UI (`ui/`) | Bound to `127.0.0.1`. Ingestion endpoint accessible only on lab host-only adapter IP. |
| **Lab VM (Windows 11)** | Sysmon, Windows Security, PowerShell logging, System channels, PowerShell collector task | Isolated host-only network. NAT enabled strictly during tool setup. |

## Subsystem Interfaces

- **EventStore:** Abstract interface (`add`, `get`, `search`, `iter_time_range`, `count`) implemented by `SqliteEventStore`.
- **Detection Engine:** Single-event Sigma rules and YAML-defined stateful rules (thresholds, distinct counts, sequences, cooldowns).
- **Threat Case Engine:** Aggregates findings, resolves entities (keyed by SID and host), and creates immutable evidence snapshots.
- **LLM Provider:** Common contract supporting Ollama (local) and Gemini SDK with structured output validation.
- **Claim Verification:** Re-reads stored event by `event_uid` and validates cited fields verbatim before presenting findings to analysts.


---

## Phase P2 Specification Clarification: Host Environment & Dual-Listener Binding

The original `SOC_PRIME_BUILD_SPEC.md` describes a Windows host PC running the backend.
The actual host platform for this development workspace is **Kali Linux**, while the monitored sensor remains an isolated **Windows Lab Virtual Machine** in VirtualBox.

### Topology Realization & Port Binding
- **Control Plane (`api.main:app`):** Listens on `127.0.0.1:8000`. Exposes UI routes, health checks, collector read queries, and quarantine views. Never exposed to the guest VM or external network.
- **Sensor Listener (`api.collector_app:collector_app`):** Listens on `192.168.56.1:8001` (assigned to VirtualBox host-only interface `vboxnet0`). Exposes only `/health`, `/api/v1/ingest/raw-xml`, and `/api/v1/collectors/` push routes.
- **Firewall Rule:** `sudo ufw allow in on vboxnet0 to 192.168.56.1 port 8001` strictly scopes incoming VM traffic.
- **Wildcard Bind Prohibition:** Binds to `0.0.0.0` or `::` are strictly rejected by `api.config.Settings` validation.
