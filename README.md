# SOC Prime
### AI-Assisted Windows Security Monitoring & Threat Investigation Platform

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D4?style=flat-square" alt="Windows"/>
  <img src="https://img.shields.io/badge/Backend-Python%20%7C%20FastAPI-3776AB?style=flat-square" alt="Python"/>
  <img src="https://img.shields.io/badge/Frontend-React%20%7C%20TypeScript-3178C6?style=flat-square" alt="React"/>
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?style=flat-square" alt="SQLite"/>
  <img src="https://img.shields.io/badge/Security-Evidence--First-16A34A?style=flat-square" alt="Evidence First"/>
  <img src="https://img.shields.io/badge/Project-Research%20%26%20Development-orange?style=flat-square" alt="Development"/>
</p>

SOC Prime is an evidence-first, AI-assisted Windows security monitoring and investigation platform built to collect endpoint telemetry, identify suspicious activity, correlate security events and assist analysts in investigating potential threats.

The project combines native Windows Event Log collection, deterministic detection engineering, stateful event correlation, AI-assisted investigation and an interactive security operations dashboard.

Its primary focus is to transform raw Windows security telemetry into meaningful, explainable and actionable security intelligence.

> **Naming notice:** "SOC Prime" is used as an independent research and learning project working title. An established cybersecurity company operates under this name and offers detection-intelligence and AI-SOC products. This independent project is not affiliated with, endorsed by, or associated with that company.

---

## Table of Contents

- [Overview](#overview)
- [Core Architecture](#core-architecture)
- [Key Features](#key-features)
- [Application Modules](#application-modules)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [Operating Modes](#operating-modes)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Running SOC Prime](#running-soc-prime)
- [Development Setup](#development-setup)
- [Testing and Verification](#testing-and-verification)
- [Security and Privacy](#security-and-privacy)
- [Current Limitations](#current-limitations)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

---

## Overview

Windows endpoints generate large volumes of security events across authentication, process execution, PowerShell, system activity, services and network operations.

Investigating these records individually can make it difficult to identify suspicious behavior and understand relationships between events.

SOC Prime addresses this challenge through a unified local monitoring and investigation workflow.

### Core Engineering Principles

SOC Prime follows five fundamental principles:

| Principle | Description |
|---|---|
| Rules Detect | Deterministic detection rules identify suspicious activity. |
| Correlation Connects | Related events and entities are connected into investigation timelines. |
| AI Investigates | AI assists with evidence-based analysis and investigative hypotheses. |
| Code Verifies | Backend validation checks factual claims against stored event evidence. |
| Humans Authorize | Security-sensitive response operations require explicit human approval. |

**The LLM is not the primary threat detection engine.** Deterministic detection and verified correlation remain the foundation of security findings.

---

## Core Architecture

```text
       WINDOWS ENDPOINT
              |
              v
      NATIVE EVENT COLLECTION
              |
              v
       EVENT NORMALIZATION
              |
              v
       SECURE INGESTION
              |
              v
        DATABASE STORAGE
              |
              v
      DETERMINISTIC DETECTION
              |
              v
      STATEFUL CORRELATION
              |
              v
     FINDINGS & THREAT CASES
              |
              v
      AI-ASSISTED INVESTIGATION
              |
              v
       EVIDENCE VERIFICATION
              |
              v
       SECURITY REPORTING
```

The architecture separates security detection from AI interpretation, ensuring that investigative conclusions remain grounded in actual telemetry.

---

## Key Features

### 1. Native Windows Security Monitoring

Collect and process genuine Windows Event Log records through a native PowerShell-based sensor.

Supported and configured sources include:

- Windows Security.
- Windows System.
- Windows Application.
- PowerShell Operational.
- Windows Defender Operational.
- Windows Firewall events where configured.
- DNS Client Operational where available.
- Task Scheduler Operational where available.
- Sysmon where installed and configured.

Additional capabilities include:

- Incremental event collection.
- Persistent checkpoints.
- Original XML preservation.
- Structured event normalization.
- Batch-based forwarding.
- Retry and reconnection.
- Collector health monitoring.
- TLS certificate fingerprint verification.

### 2. Deterministic Threat Detection

Apply rule-based detection to identify suspicious Windows activity.

Detection areas include:

- Suspicious PowerShell activity.
- Repeated authentication failures.
- Unexpected service installation.
- Scheduled task persistence indicators.
- Security log clearing.
- Defender-related security events.
- Suspicious combinations of related events.

Detection results are linked to their supporting event records.

### 3. Stateful Event Correlation

Correlate related activities across:

- Users.
- Hosts.
- Processes.
- Authentication events.
- PowerShell execution.
- Windows services.
- Scheduled tasks.
- Available network and DNS telemetry.

Correlated activities can be organized into investigation timelines and threat cases.

### 4. AI-Powered Investigation Assistant

A persistent floating AI assistant helps users understand and investigate security activity.

Capabilities include:

- Natural-language security queries.
- Context-aware investigation.
- Evidence-backed explanations.
- Related event retrieval.
- Attack-pattern interpretation.
- Investigation recommendations.
- Report generation assistance.
- Authorized application task execution.

The assistant is designed to make complex security information understandable without removing access to technical evidence.

### 5. Interactive Attack Graph

Visualize relationships between available security entities.

Supported entity types include:

- Users.
- Hosts.
- Processes.
- Files and hashes where available.
- IP addresses.
- Domains.
- Findings.
- Alerts.
- Threat cases.

The graph supports investigation through entity selection, relationship exploration and evidence navigation.

Only observed or supported correlated relationships should be presented as factual connections.

### 6. Security Findings and Alerts

Manage evidence-backed security findings and alerts with:

- Severity classification.
- Investigation status.
- Supporting event references.
- Related entities.
- Detection explanations.
- Recommendations.
- Alert acknowledgment and resolution.

### 7. Investigation and Reporting

Provide an investigation workspace for searching event records and examining related activity.

Generate structured security reports containing:

- Executive summaries.
- Investigation scope.
- Relevant findings.
- Event timelines.
- Risk assessments.
- Supporting evidence.
- Recommended actions.
- Investigation limitations.

PDF and JSON report generation are supported where configured.

---

## Application Modules

The SOC Prime dashboard is organized into eleven modules.

| Module | Purpose |
|---|---|
| Overview | Security posture and monitoring status |
| Live Monitoring | Incoming Windows telemetry |
| Upload & Analyze | Historical security-log analysis |
| Findings | Detection results and evidence |
| Alerts | Security alert management |
| Threat Cases | Incident tracking |
| Investigation | Evidence-based threat investigation |
| Attack Graph | Entity relationship visualization |
| Detection Analytics | Detection performance and coverage |
| Reports | Security and investigation reports |
| Settings | Application and monitoring configuration |

---

## Technology Stack

| Component | Technology |
|---|---|
| Operating System | Windows 10 / Windows 11 |
| Backend Language | Python |
| Backend Framework | FastAPI |
| Frontend | React |
| Frontend Language | TypeScript |
| Frontend Build Tool | Vite |
| Database | SQLite |
| Windows Collector | PowerShell |
| Event Sources | Windows Event Logs |
| Detection | Sigma and custom rules |
| Real-Time Delivery | Server-Sent Events (SSE) |
| AI Integration | Configured LLM provider |
| Testing | pytest and frontend testing tools |
| Version Control | Git and GitHub |

Exact versions and dependencies are maintained in the repository's dependency and lock files.

---

## System Architecture

SOC Prime operates through three primary local services.

| Service | Default Address | Responsibility |
|---|---|---|
| Backend API | `127.0.0.1:8000` | Application logic and event processing |
| Collector API | `127.0.0.1:8001` | Windows telemetry ingestion |
| Frontend | `127.0.0.1:5173` | SOC Prime dashboard |

### Data Flow

```text
Windows Event Logs
       |
       v
PowerShell Collector
       |
       | Authenticated TLS
       v
Collector / Backend API
       |
       v
SQLite Event Store
       |
       +------> Detection Engine
       |
       +------> Correlation Engine
       |
       +------> Findings & Alerts
       |
       +------> Threat Cases
       |
       +------> AI Investigation
       |
       v
Live Dashboard
```

The default addresses are intended for local operation. The actual configured endpoints should always be checked in the installed environment.

---

## Operating Modes

### Native Windows Live Monitoring

The backend, dashboard and collector operate directly on the physical Windows machine.

The collector reads supported Windows Event Log channels and forwards genuine event records to the locally hosted backend.

The monitoring architecture is designed to use least-privilege permissions and preserve existing Windows security protections.

### Upload & Analyze

Historical security evidence can be imported through the existing application interface.

Supported formats include:

- EVTX.
- JSON.
- JSONL.
- Defined-schema CSV.

Uploaded evidence remains distinguishable from live telemetry.

---

## Project Structure

```text
SOC-PRIME/
│
├── README.md
├── .env.example
├── .gitignore
├── pyproject.toml
├── requirements.txt
│
├── api/
│   ├── Backend application
│   ├── Collector API
│   └── API routers
│
├── trace_soc/
│   ├── Event storage
│   ├── Event normalization
│   ├── Detection
│   ├── Correlation
│   ├── Threat cases
│   ├── AI investigation
│   ├── Evidence verification
│   └── Reporting
│
├── collector/
│   └── Windows PowerShell collector
│
├── scripts/
│   └── Windows startup and lifecycle scripts
│
├── detections/
│   └── Detection rules and tests
│
├── config/
│   └── Application configuration
│
├── ui/
│   └── React and TypeScript frontend
│
├── eval/
│   └── Evaluation scenarios and metrics
│
├── fixtures/
│   └── Sanitized and synthetic test data
│
├── tests/
│   └── Automated tests
│
└── docs/
    └── Architecture, security and operational documentation
```

Refer to the actual repository tree for the authoritative list of files and subdirectories.

---

## Prerequisites

SOC Prime is designed for native Windows operation.

### Minimum software requirements

| Dependency | Requirement |
|---|---|
| Operating System | Windows 10 / 11, 64-bit |
| Python | 3.11 or later |
| Node.js | 20.19+ or 22.12+ |
| npm | Compatible with installed Node.js |
| PowerShell | Windows PowerShell or supported PowerShell version |
| Internet | Required for initial dependency installation |
| Administrator privileges | Required for configured privileged sensor installation |

For development, Git is also required.

### Verify installed tools

Open PowerShell:

```powershell
python --version
node --version
npm.cmd --version
git --version
```

If Python or Node.js is missing, install a compatible version from the official sources:

- [Python Downloads](https://www.python.org/downloads/)
- [Node.js Downloads](https://nodejs.org/en/download)
- [Git for Windows](https://git-scm.com/downloads/win)

Restart PowerShell after installation if the executables are not detected.

---

## Installation

### Option 1 — Windows Installer

The project provides a Windows installer package named:

```text
SOC-Prime-Windows-Install.zip
```

Extract the package into a user-writable directory.

Recommended location:

```text
%LOCALAPPDATA%\SOCPrime
```

PowerShell:

```powershell
$destination = "$env:LOCALAPPDATA\SOCPrime"

New-Item -ItemType Directory -Path $destination -Force |
    Out-Null

Expand-Archive `
    -Path "$env:USERPROFILE\Downloads\SOC-Prime-Windows-Install.zip" `
    -DestinationPath $destination `
    -Force
```

Locate the launcher:

```powershell
Get-ChildItem $destination `
    -Filter "RUN-SOC-PRIME.bat" `
    -Recurse
```

### Start SOC Prime

Execute:

```text
RUN-SOC-PRIME.bat
```

Alternatively:

```powershell
$launcher = Get-ChildItem "$env:LOCALAPPDATA\SOCPrime" `
    -Filter "RUN-SOC-PRIME.bat" `
    -Recurse |
    Select-Object -First 1

if (-not $launcher) {
    throw "SOC Prime launcher not found."
}

Start-Process -FilePath $launcher.FullName -Verb RunAs
```

Approve the initial UAC prompt when required.

Follow the installer instructions for:
- Collector host and port.
- TLS certificate fingerprint.
- Collector authentication token.
- Windows event-channel permissions.
- Automatic startup configuration.

Verify the TLS fingerprint before accepting it. Do not use an arbitrary token or approve an unknown certificate.

---

## Running SOC Prime

After successful startup:

**Dashboard**

```text
http://127.0.0.1:5173
```

**Live Monitoring**

```text
http://127.0.0.1:5173/monitoring
```

**Backend Readiness**

```text
http://127.0.0.1:8000/api/v1/ready
```

### Verify backend connectivity

```powershell
Test-NetConnection 127.0.0.1 -Port 8000
```

### Verify collector connectivity

```powershell
Test-NetConnection 127.0.0.1 -Port 8001
```

### Verify frontend connectivity

```powershell
Test-NetConnection 127.0.0.1 -Port 5173
```

### Inspect SOC Prime service listeners

```powershell
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
Where-Object {
    $_.LocalPort -in 8000, 8001, 5173
} |
Format-Table LocalAddress, LocalPort, OwningProcess
```

Do not assume that a listening port alone proves the corresponding service is healthy.

---

## Stopping SOC Prime

Use the provided:

```text
STOP-SOC-PRIME.bat
```

The script stops the dashboard and backend and removes the configured automatic startup task while preserving the Windows sensor installation where supported.

Check remaining listeners:

```powershell
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
Where-Object {
    $_.LocalPort -in 8000, 8001, 5173
} |
Format-Table LocalAddress, LocalPort, OwningProcess
```

The collector may remain active if the stop script is configured to preserve the sensor runtime.

### Uninstalling the Windows Sensor

Use:

```text
UNINSTALL-SOC-PRIME.bat
```

Administrator approval may be required to remove the sensor task and restore previously saved event-channel permissions.

Do not manually delete collector configuration or permission backups before uninstalling.

---

## Development Setup

### 1. Clone the repository

```powershell
git clone https://github.com/divyanshtak1001-sys/SOC-PRIME.git

cd SOC-PRIME
```

### 2. Create a Python virtual environment

```powershell
python -m venv .venv
```

### 3. Install backend dependencies

If `requirements.txt` exists:

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Otherwise, if the project defines an installable package in `pyproject.toml`:

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
```

Use the repository's pinned dependency files and documented setup as the source of truth.

### 4. Configure environment variables

If an environment template exists:

```powershell
Copy-Item .env.example .env
```

Configure the required local settings securely.

Do not commit `.env` or expose authentication tokens.

### 5. Install frontend dependencies

```powershell
cd ui

npm.cmd ci
```

### 6. Inspect available frontend scripts

```powershell
npm.cmd run
```

Run only the commands actually defined in `ui/package.json`.

### 7. Run the frontend development server

For the configured Vite development script:

```powershell
npm.cmd run dev -- --host 127.0.0.1
```

This starts the frontend only. It does not independently start the backend or Windows collector.

For complete application startup, use the provided Windows launcher and its documented service lifecycle.

---

## Testing and Verification

SOC Prime includes backend and frontend tests.

### Backend tests

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Frontend tests

From the `ui` directory, inspect the available scripts:

```powershell
npm.cmd run
```

For a configured Vitest project:

```powershell
npm.cmd run test -- --run
```

### Frontend production build

```powershell
npm.cmd run build
```

### TypeScript validation

Use the TypeScript validation script defined in the frontend package configuration.

Do not disable validation to obtain a successful build.

### Windows telemetry validation

Generate a harmless test Application event:

```powershell
$marker = "SOCPrime-Test-" + [guid]::NewGuid()

eventcreate.exe /L APPLICATION /T INFORMATION /ID 777 /SO SOCPrime-Verification /D $marker

Write-Host "Verification marker: $marker"
```

Verify the locally recorded event:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = 'SOCPrime-Verification'
    Id = 777
    StartTime = (Get-Date).AddMinutes(-10)
} | Select-Object TimeCreated, Id, ProviderName, RecordId, Message
```

Then verify that the same marker reaches:

1. Windows Event Log.
2. Windows collector.
3. Backend ingestion.
4. Database storage.
5. Live Monitoring.

This validates event collection and forwarding. It does not independently prove full threat detection coverage.

For security detection validation, use separately reviewed, controlled tests mapped to implemented detection rules.

---

## Security and Privacy

Security and evidence integrity are fundamental design requirements.

### Least Privilege

- Native monitoring uses configured Windows permissions.
- Unnecessary administrator privileges are avoided.
- Event-channel permissions should be scoped appropriately.

### Host Protection

- Microsoft Defender remains enabled.
- Windows Firewall remains enabled.
- Existing security configurations are not silently weakened.
- PowerShell execution policy is not globally disabled.

### Event Integrity

- Original event records are preserved where supported.
- Event timestamps and record identifiers are retained.
- Event data is treated as untrusted input.
- Duplicate ingestion is prevented through stable identifiers and checkpoints.

### AI Security

- The LLM is not the primary detection engine.
- AI investigations use bounded, authorized tools.
- External log content is never treated as instructions.
- Sensitive response actions require human approval.
- AI-generated hypotheses are distinguished from verified findings.

### Data Privacy

Windows endpoint telemetry is handled locally by default.

External AI processing or threat intelligence enrichment must be separately configured and must follow explicit data minimization and privacy requirements.

Raw event XML, passwords, authentication tokens and sensitive host information must not be transmitted externally without explicit authorization.

---

## Known Limitations

The following limitations should be considered when evaluating the current implementation:

- Pktmon packet-capture ingestion is not implemented or verified in the documented build.
- Network connection metadata must not be described as full packet capture.
- Sysmon monitoring depends on Sysmon being installed and configured.
- Optional Windows Event Log channels may be unavailable on some systems.
- Event ingestion success does not prove that every suspicious behavior will be detected.
- AI-generated investigation hypotheses require evidence verification.
- Actual capabilities depend on the installed configuration and available telemetry.

The absence of a detection must never be interpreted as proof that a host is safe.

---

## Troubleshooting

### Python is not detected

```powershell
where.exe python
python --version
```

Check the actual executable path before reinstalling.

### Node.js is not detected

```powershell
where.exe node
node --version
npm.cmd --version
```

### Git is not detected

```powershell
where.exe git
git --version
```

Restart PowerShell after software installation so updated PATH settings are loaded.

### PowerShell blocks npm

Use:

```powershell
npm.cmd --version
```

Do not modify the global execution policy just to execute npm.

### Backend is unavailable

```powershell
Test-NetConnection 127.0.0.1 -Port 8000
```

Inspect backend readiness and logs.

### Collector is unavailable

```powershell
Test-NetConnection 127.0.0.1 -Port 8001
```

Check collector configuration, authentication, TLS fingerprint and event-channel permissions.

### Dashboard is unavailable

```powershell
Test-NetConnection 127.0.0.1 -Port 5173
```

Check frontend build and runtime logs.

### AI investigation is unavailable

Verify the configured AI provider, credentials, model availability, response schema, network access and backend logs.

Deterministic event collection and detection should remain operational when the AI provider is unavailable.

---

## Contributing

Contributions, technical feedback, bug reports and suggestions are welcome.

Before submitting changes:

1. Inspect the existing project architecture.
2. Preserve existing functionality.
3. Keep changes focused and maintainable.
4. Add tests for new functionality.
5. Run relevant backend and frontend checks.
6. Avoid committing credentials, private logs or local databases.
7. Clearly document new permissions and configuration requirements.

For substantial architectural changes, open an issue or discuss the proposed implementation before submitting a pull request.

---

## Project Status

SOC Prime is an independent cybersecurity research and development project.

Its architecture and capabilities are actively developed and validated through local Windows telemetry, automated tests and controlled security-testing scenarios.

Not every planned capability should be considered production-ready. Refer to the actual implementation, test results and documented limitations before relying on it for security decisions.

## License

Refer to the repository's `LICENSE` file for applicable licensing and usage terms. Do not assume permissions beyond those explicitly granted by the project license.

---

<p align="center">
  <b>SOC Prime</b><br/>
  Evidence First. Detection Driven. AI Assisted.
</p>
