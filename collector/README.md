# SOC Prime — Windows Telemetry Collector

> **Component:** PowerShell 5.1 Event Log Collector
> **Target Sensor:** Dedicated Windows 10/11 Lab Virtual Machine
> **Backend Integration:** `POST /api/v1/ingest/raw-xml` on the scoped host-only listener (`http://192.168.56.1:8001`)

---

## 1. Overview

The SOC Prime Windows Collector is an automated telemetry agent running on the monitored lab VM. It periodically queries Windows Event Log channels, extracts raw, unmodified event XML using the .NET `ToXml()` API, batches the events, and securely transmits them to the SOC Prime ingestion engine on the host.

### Monitored Event Channels
1. `Microsoft-Windows-Sysmon/Operational` (Sysmon process creation, network connects, file creation, pipe/WMI)
2. `Security` (Process creation 4688, logon 4624, logoff 4634, account changes 4720+, log clear 1102)
3. `Microsoft-Windows-PowerShell/Operational` (Script block execution 4104, module logging 4103)
4. `System` (System events, driver load, service install 7045, log clear 104)

### Non-Negotiable Operational Principles
- **No In-Flight XML Modification:** Event XML payloads are retrieved via `.ToXml()` and sent verbatim to preserve forensic integrity and hash matchability.
- **Durable Checkpoints:** EventRecordID checkpoints are stored locally per-channel in JSON and are advanced **only** when the backend confirms `acknowledged: true`.
- **Log Clear Detection:** Channel clear events (1102 in Security, 104 in System) or unexpected record ID regressions trigger a `POST /api/v1/collectors/checkpoint-reset` alert notice.
- **Periodic Health Telemetry:** A periodic heartbeat informs the backend of collector health, last seen time, and per-channel record lag.
- **Exponential Backoff:** If the backend listener is temporarily unavailable or returns HTTP 503, the collector retries with backoff (1s, 2s, 4s, 8s, 16s, up to 30s) and honors `Retry-After`.

---

## 2. Prerequisites

- **Operating System:** Windows 10 / 11 (64-bit) running inside an isolated lab VM.
- **PowerShell:** Windows PowerShell 5.1 (default on Windows 10/11).
- **Privileges:** Local Administrator rights (for access to the Security event log).
- **Network Interface:** VirtualBox Host-Only Adapter attached (e.g. `192.168.56.101+`), able to reach the host listener at `http://192.168.56.1:8001`.
- **Telemetry Configuration:** Sysmon installed and Windows Audit Policies configured (see `lab/setup-windows-vm.ps1`).

---

## 3. Installation Guide

### Step 1: Copy Files to Lab VM
Copy the `collector/` directory into the Windows VM (e.g. via VirtualBox Shared Folders or drag-and-drop).

### Step 2: Run Installer as Administrator
Open an elevated Administrator PowerShell prompt:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
cd C:\path\to\collector
.\install-collector.ps1
```

When prompted, paste the collector Bearer token generated on the Kali host:
```bash
# On Kali host:
grep SOC_PRIME_COLLECTOR_TOKEN .env
```

The installer will:
1. Create `C:\ProgramData\SOCPrime\` (`collector\`, `config\`, `state\`, `logs\`) with strict least-privilege NTFS ACLs.
2. Prompt for connection parameters, server TLS SHA-256 pin verification, and authentication token (`SOC_PRIME_COLLECTOR_TOKEN`).
3. Protect the token via Windows DPAPI (`collector.token.dpapi`) inside `NT AUTHORITY\LOCAL SERVICE`.
4. Grant read-only (`0x1`) event channel permissions (via `Event Log Readers` + read-only SDDL where needed — never `SYSTEM` and never Clear access) and verify every enabled channel before completing.
5. Register Windows Scheduled Task (`SOCPrimeCollector`) to run silently in the background under `NT AUTHORITY\LOCAL SERVICE`.

---

## 4. Configuration Reference (`config.json`)

Located at `C:\ProgramData\SOCPrime\config.json`:

```json
{
  "backend_url": "http://192.168.56.1:8001",
  "token_file": "C:\\ProgramData\\SOCPrime\\collector.token",
  "collector_id": "win11-lab-vm-01",
  "batch_size": 50,
  "poll_interval_seconds": 5,
  "heartbeat_interval_seconds": 30,
  "checkpoint_file": "C:\\ProgramData\\SOCPrime\\checkpoints.json",
  "log_file": "C:\\ProgramData\\SOCPrime\\collector.log",
  "channels": [
    "Microsoft-Windows-Sysmon/Operational",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "System"
  ]
}
```

| Key | Description |
|---|---|
| `backend_url` | Host collector listener URL. Must point to host-only IP and port 8001 (never public IP or 0.0.0.0). |
| `token_file` | Absolute path containing the secret Bearer token. |
| `collector_id` | Unique identifier string for this sensor instance. |
| `batch_size` | Maximum events retrieved per channel per poll (default: 50). |
| `poll_interval_seconds` | Sleep time between channel poll iterations (default: 5s). |
| `heartbeat_interval_seconds` | Frequency of telemetry heartbeats sent to backend (default: 30s). |
| `checkpoint_file` | Path to persistent JSON state of highest acknowledged EventRecordIDs. |
| `log_file` | Local text log path for collector execution status and errors. |
| `channels` | Array of Windows event log channel names to monitor. |

---

## 5. Manual Testing and Operation

To run the collector interactively in the foreground (useful for debugging):

```powershell
powershell.exe -ExecutionPolicy Bypass -File "C:\ProgramData\SOCPrime\windows_collector.ps1" -ConfigFile "C:\ProgramData\SOCPrime\config.json"
```

To control the automated Scheduled Task:
```powershell
# Start task
Start-ScheduledTask -TaskName "SOCPrimeCollector"

# Check status
Get-ScheduledTask -TaskName "SOCPrimeCollector"

# Stop task
Stop-ScheduledTask -TaskName "SOCPrimeCollector"
```

---

## 6. Troubleshooting

| Symptom | Probable Cause | Resolution |
|---|---|---|
| HTTP 401 Unauthorized | Token missing in request header | Verify `collector.token` is populated and readable. |
| HTTP 403 Forbidden | Token mismatch with host `.env` | Ensure token in `collector.token` matches `SOC_PRIME_COLLECTOR_TOKEN` on host. |
| Connection Refused | Host collector listener not running | Start backend on Kali: `uvicorn api.collector_app:collector_app --host 192.168.56.1 --port 8001`. |
| Port unreachable | Firewall blocking port 8001 | Check Kali ufw: `sudo ufw allow in on vboxnet0 to 192.168.56.1 port 8001`. |
| "Access is denied" on Security log | `LOCAL SERVICE` lacks `Event Log Readers` refresh or read-only SDDL | Reboot VM or re-run installer and accept read-only `(A;;0x1;;;S-1-5-19)` SDDL verification (never run as `SYSTEM`). |

---

## 7. Mandatory UNVERIFIED Items

In compliance with `SOC_PRIME_BUILD_SPEC.md` Section 19, the following items remain **UNVERIFIED** until empirical validation on the running lab VM:

1. **`Get-WinEvent` XPath Filtering:** Exact behavior of `*[System[EventRecordID > $checkpoint]]` on 64-bit Windows when EventRecordID exceeds large integers or when logs rotate.
2. **EventRecordID Behavior after Log Clear:** Whether EventRecordID resets to `1` or continues incrementing after `wevtutil cl` or event 1102.
3. **Real Windows XML Structure:** Minor tag/namespace variations between Windows 10 and Windows 11 builds (verified on synthetic/spec XML; real .evtx capture pending).
4. **Sysmon / Collector Truncation Limits:** Exact byte/character boundary where Sysmon cuts off command lines or PowerShell script blocks.
5. **PowerShell 4104 Fragment Fields:** Exact XML naming and order of `ScriptBlockId`, `MessageNumber`, and `MessageTotal` during multi-part script block logging (handled in P3 normalization).
