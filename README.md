# SOC Prime

> **Naming notice:** "SOC Prime" is used here as an independent research and learning project working title. An established cybersecurity company operates under this name and offers detection-intelligence and AI-SOC products. This independent project is not affiliated with or endorsed by that company.

SOC Prime is an evidence-first, AI-assisted Windows Security Monitoring and Investigation System designed for educational, research, and detection engineering portfolio purposes.

## Core Architecture Principle

```
COLLECT → NORMALIZE → STORE → DETECT → CORRELATE → CREATE THREAT CASE → AI INVESTIGATE → VERIFY EVIDENCE → GENERATE REPORT
```

1. **Rules detect:** Deterministic detection rules identify suspicious behavior. The LLM is never the primary detector.
2. **Correlation connects:** Correlates disparate event signals and entities into unified Threat Cases.
3. **AI investigates:** Generates structured investigative hypotheses using bounded, read-only tools.
4. **Code verifies:** Python code verifies every factual claim against immutable raw event logs before analyst presentation.
5. **Humans authorize:** Response actions require human confirmation; no automatic containment in V1.

## Operating Modes

- **Mode 1 — Native Windows Live Monitoring:** The backend, dashboard, and PowerShell sensor run on the same physical Windows 10/11 machine. The sensor reads Windows Event Logs as `NT AUTHORITY\LOCAL SERVICE` and posts genuine event XML to the loopback-only backend. Sysmon and DNS Client channels are collected only when available.
- **Mode 2 — Upload & Analyze:** Historical log analysis supporting `.evtx`, `.json`/`.jsonl`, and defined-schema `.csv` files.

## Project Structure

```
soc-prime/
  README.md
  .env.example
  .gitignore
  pyproject.toml / requirements.txt (pinned)
  trace_soc/            # Core library (EventStore, detection, cases, LLM, ingest, reports)
  api/                  # FastAPI backend application
  collector/            # Native Windows PowerShell event-log sensor
  scripts/windows/      # One-click local backend and dashboard lifecycle
  detections/           # Sigma and stateful detection rules with tests
  config/               # Account, asset, and routing policies
  ui/                   # Next.js web application
  eval/                 # Evaluation scenarios and metrics harness
  fixtures/             # Synthetic test events and sanitized samples
  tests/                # Automated pytest suite
  docs/                 # Architecture, threat model, limitations, runbook
```

## Quick Start

1. Extract `SOC-Prime-Windows-Install.zip` to a user-writable folder.
2. Ensure Python 3.11+ and a Vite-compatible Node.js version (20.19+ or 22.12+) are installed.
3. Double-click `RUN-SOC-PRIME.bat` and approve its one-time UAC prompt to install the least-privilege Windows sensor.

The launcher creates a local Python environment, installs pinned backend and UI dependencies,
configures loopback-only services, starts the dashboard, and opens
`http://127.0.0.1:5173/monitoring`. It does not change global PowerShell execution policy.
At user sign-in, a limited scheduled task starts the local stack and supervises service
restarts. Use `STOP-SOC-PRIME.bat` to stop monitoring and remove that auto-start task; use
`UNINSTALL-SOC-PRIME.bat` to remove the sensor task and restore its saved channel permissions.

The collector reports only genuine Windows event records. Sysmon network/DNS events require
Sysmon to already be installed. This build does not yet ingest Pktmon packet captures; it must
not be described as confirming live packet capture.

## Security & Privacy Non-Negotiables

- **Host Safety:** Native monitoring runs only on the Windows machine where the user explicitly installs it. No telemetry is sent to external AI providers by default.
- **Offensive Actions:** The coding assistant never executes offensive or exploit commands.
- **Untrusted Input:** All log content is treated as untrusted data; parsed with `defusedxml`; no arbitrary code execution.
- **Privacy:** Personal host telemetry is never forwarded to external AI providers.
