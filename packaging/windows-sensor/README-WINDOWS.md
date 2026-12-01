# SOC Prime — Windows Endpoint Sensor Deployment Guide

> **Architecture:**
> - **Kali Linux Server:** Runs the FastAPI backend, SQLite database, normalization, detection engine, AI investigation, and web UI (`127.0.0.1:8000` control plane + host-only `192.168.56.1:8001` collector listener).
> - **Windows Lab VM Sensor:** Runs ONLY this lightweight PowerShell 5.1 telemetry collector (`NT AUTHORITY\LOCAL SERVICE`). No Python, no Node.js, no Docker, no database, and no frontend are installed on Windows.

---

## 1. Security & Privilege Model

- **Execution Identity:** `NT AUTHORITY\LOCAL SERVICE` (least-privilege built-in Windows service account; does **not** run as `NT AUTHORITY\SYSTEM`).
- **Required Permissions (Granted Once During Install):**
  - Added `NT AUTHORITY\LOCAL SERVICE` to built-in `Event Log Readers` group.
  - Scoped read-only (`0x1`) SDDL ACE `(A;;0x1;;;S-1-5-19)` appended strictly where needed (for example `Microsoft-Windows-Sysmon/Operational`, preserving existing DACLs). Never grants Clear (`0x4`) or Write (`0x2`) access on `Security` or other channels.
  - NTFS ACLs lock `C:\ProgramData\SOCPrime\config\` (including `collector.token.dpapi`) so standard users have zero access and `LOCAL SERVICE` has read-only access.
  - Only `C:\ProgramData\SOCPrime\state\` (`checkpoints.json`) and `C:\ProgramData\SOCPrime\logs\` (`collector.log`, `status.json`) are writable by `LOCAL SERVICE`.
- **Fail-Closed Verification:** The installer verifies DPAPI token decryption and real `Get-WinEvent` read access on every selected channel AS `NT AUTHORITY\LOCAL SERVICE` before completing. It never silently falls back to `SYSTEM`.
- **Non-Intrusive:** Reads only configured event channels (`Microsoft-Windows-Sysmon/Operational`, `Security`, `Microsoft-Windows-PowerShell/Operational`, `System`), runs at `BelowNormal` process priority, keeps zero interactive desktop window, never hooks processes, and never executes log strings.

---

## 2. VirtualBox & Kali Linux Preparation (Run Once on Kali Host)

1. **Create / Attach Host-Only Network in VirtualBox (`vboxnet0`):**
   - Check current host interfaces on Kali:
     ```bash
     ip -brief addr
     VBoxManage list hostonlyifs
     ```
   - If `vboxnet0` does not exist yet:
     ```bash
     VBoxManage hostonlyif create
     VBoxManage hostonlyif ipconfig vboxnet0 --ip 192.168.56.1 --netmask 255.255.255.0
     ```
   - Power off the Windows VM in VirtualBox, then attach Adapter 2 as Host-Only (`vboxnet0`):
     - GUI: **Settings → Network → Adapter 2 → Enable → Attached to: Host-only Adapter → Name: vboxnet0**
     - Or CLI: `VBoxManage modifyvm "<VM_NAME>" --nic2 hostonly --hostonlyadapter2 vboxnet0`
   - Boot the Windows VM.

2. **Firewall Rule on Kali (`ufw`):**
   ```bash
   sudo ufw allow in on vboxnet0 to 192.168.56.1 port 8001 proto tcp comment "SOC Prime Collector Listener"
   sudo ufw enable   # if ufw is currently disabled
   sudo ufw status verbose
   ```

3. **Optional HTTPS Self-Signed Certificate (Recommended):**
   ```bash
   ./scripts/generate_collector_cert.sh 192.168.56.1
   ```
   Copy the printed `SHA-256` fingerprint to verify during the Windows setup wizard.

4. **Start Kali Backend Listeners (Two Separate Terminals):**
   - Terminal 1 (Control Plane — Localhost Only):
     ```bash
     uvicorn api.main:app --host 127.0.0.1 --port 8000
     ```
   - Terminal 2 (Collector Listener — Host-Only IP Only, with TLS if generated):
     ```bash
     # With TLS (recommended):
     uvicorn api.collector_app:collector_app --host 192.168.56.1 --port 8001 \
       --ssl-keyfile .certs/collector.key --ssl-certfile .certs/collector.crt
     # Or HTTP inside isolated host-only network:
     uvicorn api.collector_app:collector_app --host 192.168.56.1 --port 8001
     ```

---

## 3. One-Click Installation on Windows VM

1. Transfer `SOC-Prime-Windows-Sensor.zip` to the Windows VM (e.g., via VirtualBox Shared Folder).
2. Verify ZIP integrity if desired (`Get-FileHash SOC-Prime-Windows-Sensor.zip -Algorithm SHA256`).
3. Extract the ZIP to a permanent or temporary folder (e.g., Desktop).
4. Ensure Windows telemetry sources (`Sysmon`, `auditpol`, PowerShell ScriptBlock logging 4104) are enabled first (see repo `lab/setup-windows-vm.ps1`).
5. **Double-click `Install-and-Start-SOCPrime.bat`**.
6. Approve the single **Windows UAC** prompt.
7. Complete the wizard prompts:
   - Kali Linux host-only IP (e.g. `192.168.56.1` — check your `vboxnet0` IP)
   - Port (`8001`), HTTPS + SHA-256 certificate pin verification
   - Collector authentication token (`SOC_PRIME_COLLECTOR_TOKEN` from Kali `.env`)
   - Enabled channels, polling interval (`5s`), batch size (`50`), auto-start at boot (`Y`)
8. Once verification succeeds, the installer window closes automatically after 8 seconds, leaving the collector running silently in the background under `NT AUTHORITY\LOCAL SERVICE` with no open desktop terminal.

---

## 4. Operational Controls

| Script | Elevation Required? | Action |
|---|---|---|
| `Status-SOCPrime.bat` | **No** | Shows process state, Linux `/api/v1/health` reachability, last event TX time, per-channel checkpoints, measured CPU/memory usage, and tail of `collector.log`. |
| `Start-SOCPrime.bat` | No (if Task SDDL applied; UAC fallback only if denied) | Starts the `SOCPrimeCollector` background task. |
| `Stop-SOCPrime.bat` | No (if Task SDDL applied; UAC fallback only if denied) | Stops collection cleanly without deleting evidence or resetting checkpoints. |
| `Uninstall-SOCPrime.bat` | **Yes** (once) | Removes SOC Prime tasks, scripts, and DPAPI token; restores original channel SDDLs; optionally preserves or deletes logs/checkpoints. Never uninstalls Sysmon. |

---

## 5. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Cannot reach .../api/v1/health` | Host-only NIC missing, `ufw` blocking 8001, or `collector_app` not started | Attach Adapter 2 (`vboxnet0`), check `sudo ufw status`, ensure `uvicorn api.collector_app:collector_app` binds to `192.168.56.1:8001`. |
| `[FAIL] Security -> Access is denied` | `LOCAL SERVICE` group token hasn't refreshed after joining `Event Log Readers` | Reboot Windows VM and re-run installer, or opt into read-only `(A;;0x1;;;S-1-5-19)` SDDL during install prompt. |
| `[FAIL] Microsoft-Windows-Sysmon/Operational` not found | Sysmon not installed yet on VM | Install Sysmon (`lab/setup-windows-vm.ps1`) and re-run installer. |
| `HTTP 401/403` in heartbeat test | Token mismatch with Kali `.env` | Re-run `Install-and-Start-SOCPrime.bat` with exact `SOC_PRIME_COLLECTOR_TOKEN`. |
| `Server unreachable` after start | Kali server offline or paused | Collector holds checkpoints untouched, retries with bounded backoff up to 60s, and resumes automatically when Kali returns. |

---

## 6. Unverified Windows Runtime Items (Must Be Tested Inside VM)

Per project rules, Linux unit tests cannot certify live Windows runtime behavior. Complete these checks inside the Windows VM:
- Clean installation via double-click `Install-and-Start-SOCPrime.bat`
- DPAPI `CurrentUser` vs `LocalMachine` persistence under `NT AUTHORITY\LOCAL SERVICE`
- Actual read access for `Security`, `Sysmon/Operational`, `PowerShell/Operational`, `System`
- Real command typed in VM arriving on Kali `/api/v1/events` (after P3) / DB `events` table
- Non-admin execution of `Start-SOCPrime.bat` / `Stop-SOCPrime.bat` / `Status-SOCPrime.bat`
- Offline Kali server recovery without missing events or duplicating already-acknowledged `EventRecordID`s
- Clean uninstallation verifying Sysmon remains untouched
