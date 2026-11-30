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

- **Mode 1 — Live Windows Monitoring:** Real-time event streaming from a dedicated Windows 11 lab VM (Sysmon, Security, PowerShell, and System channels) via a PowerShell collector.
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
  collector/            # PowerShell collector script for the lab VM
  lab/                  # Lab setup scripts and guides
  detections/           # Sigma and stateful detection rules with tests
  config/               # Account, asset, and routing policies
  ui/                   # Next.js web application
  eval/                 # Evaluation scenarios and metrics harness
  fixtures/             # Synthetic test events and sanitized samples
  tests/                # Automated pytest suite
  docs/                 # Architecture, threat model, limitations, runbook
```

## Quick Start

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install pinned dependencies
pip install -r requirements-dev.txt

# 3. Environment configuration
cp .env.example .env

# 4. Run automated checks
ruff check .
mypy trace_soc api tests
pytest --cov=trace_soc --cov=api
```

## Security & Privacy Non-Negotiables

- **Host Safety:** Never monitors or attacks the personal host machine; only the dedicated lab VM is monitored.
- **Offensive Actions:** The coding assistant never executes offensive or exploit commands.
- **Untrusted Input:** All log content is treated as untrusted data; parsed with `defusedxml`; no arbitrary code execution.
- **Privacy:** Personal host telemetry is never forwarded to external AI providers.
