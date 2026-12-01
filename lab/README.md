# SOC Prime — Windows Lab Sensor & Network Setup

> **Operational Role:** Environment Setup & Lab Network Guide
> **Host Environment:** Kali Linux (running SOC Prime backend & SQLite store)
> **Sensor Environment:** Windows 10/11 Guest VM (running Sysmon, PowerShell 5.1 & Windows Collector)

---

## 1. Architecture & Network Topology

SOC Prime enforces strict boundary isolation between the operator's analysis plane and the monitored lab sensor. The host backend runs on Kali Linux, while the telemetry collector runs inside an isolated Windows virtual machine connected via a VirtualBox Host-Only network.

```
┌────────────────────────────────────────────────────────┐
│                   KALI LINUX HOST                      │
│                                                        │
│  Control Plane & UI Backend (Localhost Only):          │
│    http://127.0.0.1:8000                               │
│    (FastAPI, SQLite WAL, Investigation Engine)         │
│                                                        │
│  Isolated Collector Listener:                          │
│    http://192.168.56.1:8001 (vboxnet0 adapter only)    │
│    - Scoped strictly to /api/v1/ingest/raw-xml         │
│    - Bearer token authenticated                        │
│    - NEVER bound to 0.0.0.0 or public interface        │
└───────────────────────────▲────────────────────────────┘
                            │
               VirtualBox Host-Only Network
               Subnet: 192.168.56.0/24
               Gateway: 192.168.56.1
                            │
┌───────────────────────────▼────────────────────────────┐
│              WINDOWS 10/11 LAB SENSOR VM               │
│                                                        │
│  IP: 192.168.56.101+ (DHCP on Adapter 2)               │
│  Sensors:                                              │
│    - Microsoft-Windows-Sysmon/Operational              │
│    - Security (Audit Policies + 4688 CmdLine)          │
│    - Microsoft-Windows-PowerShell/Operational (4104)   │
│    - System                                            │
│                                                        │
│  PowerShell 5.1 Collector Service:                     │
│    - Polls channels & extracts unmodified .ToXml()     │
│    - Retains local EventRecordID checkpoints           │
│    - Sends authenticated batches to 192.168.56.1:8001  │
└────────────────────────────────────────────────────────┘
```

---

## 2. Prerequisites

1. **VirtualBox 7.x** installed on Kali Linux host.
2. **Dedicated Windows VM:** Installed and activated Windows 10 or 11 VM.
   - *Note:* In VirtualBox the VM is named `windows10`; spec targets Windows 11. Core event log structures are identical, but exact version remains UNVERIFIED.
3. **RAM & Disk:** Minimum 4 GB RAM, 50 GB storage allocated to the VM.
4. **Network Adapters:**
   - Adapter 1: NAT (used only during initial tool download/installation, then disabled).
   - Adapter 2: Host-only Adapter (`vboxnet0`), used for SOC Prime telemetry forwarding.

---

## 3. Step-by-Step Configuration Guide

### Step 1: Attach Host-Only Network Adapter (VirtualBox GUI)
1. Power off the Windows VM.
2. In VirtualBox Manager: Click `windows10` → **Settings** → **Network**.
3. Select **Adapter 2**:
   - Check **Enable Network Adapter**.
   - Attached to: **Host-only Adapter**.
   - Name: **vboxnet0**.
   - Promiscuous Mode: **Deny**.
4. Click **OK** and power on the VM.

### Step 2: Verify Host Network Interface on Kali
Ensure `vboxnet0` is active and carries the gateway IP:

```bash
ip -brief addr show vboxnet0
# Expected output:
# vboxnet0         UP             192.168.56.1/24
```

If `vboxnet0` is down, activate it:
```bash
sudo ip link set vboxnet0 up
sudo ip addr add 192.168.56.1/24 dev vboxnet0 2>/dev/null || true
```

### Step 3: Configure Kali Firewall (`ufw`)
Restrict incoming traffic on port 8001 strictly to the host-only interface:

```bash
# Allow only the host-only adapter to reach the collector listener
sudo ufw allow in on vboxnet0 to 192.168.56.1 port 8001 proto tcp comment "SOC Prime collector listener"
sudo ufw status verbose
```

### Step 4: Run Windows Sensor Configuration
On the Windows VM, launch an elevated PowerShell prompt (Run as Administrator) and execute:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
cd C:\path\to\soc_prime\lab
.\setup-windows-vm.ps1
```

This script automatically:
- Expands Security event log size to 1 GB.
- Enables granular Windows Audit Policies (Process Creation, Logon/Logoff, User Management).
- Enables command-line auditing in Event 4688 (`ProcessCreationIncludeCmdLine_Enabled = 1`).
- Activates PowerShell Deep Script Block Logging (Event 4104) and Module Logging (Event 4103).
- Provides Sysmon download and modular configuration guidance.

### Step 5: Start Backend Services on Kali
Open two terminals on Kali Linux:

**Terminal 1 — Main Control API & Future Web UI (Localhost Only):**
```bash
cd "/home/anonymous/Downloads/soc prime"
source .venv/bin/activate
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Isolated Collector Listener (Host-Only Network):**
```bash
cd "/home/anonymous/Downloads/soc prime"
source .venv/bin/activate
uvicorn api.collector_app:collector_app --host 192.168.56.1 --port 8001
```

### Step 6: Install Collector on Windows VM
Transfer `SOC-Prime-Windows-Sensor.zip` to the Windows VM, extract it, and double-click:
`Install-and-Start-SOCPrime.bat`
(Runs cleanly as `NT AUTHORITY\LOCAL SERVICE`, never `SYSTEM`, with DPAPI token protection and automatic channel permission verification.)

### Step 7: Verify Sensor-to-Backend Connectivity
From Windows VM PowerShell:
```powershell
Invoke-WebRequest -Uri "http://192.168.56.1:8001/api/v1/health" -UseBasicParsing
# Expected response: StatusCode: 200, Content: {"status":"ok",...}
```

From Kali host, verify collector registration:
```bash
curl -s http://127.0.0.1:8000/api/v1/collectors | jq .
```

---

## 4. Mandatory UNVERIFIED Items

Per `SOC_PRIME_BUILD_SPEC.md` Section 19, verify each item during initial lab testing and record findings:

1. **VirtualBox Host-Only Adapter Name:** Verify whether VirtualBox names the interface `vboxnet0` or another identifier on your Kali build.
2. **Windows Guest OS Version:** Confirm whether guest VM is Windows 10 (22H2) or Windows 11 (23H2/24H2) via `[System.Environment]::OSVersion`.
3. **`Get-WinEvent` XPath EventRecordID Filter:** Validate that `*[System[EventRecordID > N]]` correctly captures events without skipping or throwing XPath parsing exceptions.
4. **Behavior on Event Log Clear:** Verify whether `EventRecordID` resets to 1 after `wevtutil cl Security` and confirms the collector posts a `log_clear` notice.
5. **Sysmon Modular Events 17-21:** Ensure the active Sysmon XML configuration explicitly enables Pipe creation and WMI event logging.
6. **PowerShell 4104 Multi-Part Fragmentation:** Observe whether multi-fragment script blocks emit `ScriptBlockId`, `MessageNumber`, and `MessageTotal` in expected XML schema.

---

## 5. VM Snapshot Recommendation

Before conducting any event generation or collector stress testing, shut down the VM and take a clean snapshot:

```
Snapshot Name: SOCPrime-Lab-Sensor-Clean-v1
Description: Configured with Sysmon, Auditpol, PowerShell logging, and SOC Prime collector service.
```
