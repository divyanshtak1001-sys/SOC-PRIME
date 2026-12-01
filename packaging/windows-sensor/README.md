# SOC Prime — Windows 10/11 Endpoint Sensor Package

> **Architecture:**
> - **Kali Linux Server:** Runs FastAPI backend, SQLite WAL database, normalization, control plane (`127.0.0.1:8000`), isolated collector listener (`192.168.56.1:8001`), and web dashboard (`http://127.0.0.1:5173`).
> - **Windows VM (Tested Target: Windows 10 Home, Build 19045):** Runs ONLY this lightweight PowerShell 5.1 collector under `NT AUTHORITY\LOCAL SERVICE`. Zero Python, Node.js, or Docker dependencies on Windows.

---

## 1. Security & Least-Privilege Model

- **Execution Identity:** `NT AUTHORITY\LOCAL SERVICE` (never auto-runs or falls back to `NT AUTHORITY\SYSTEM`).
- **Windows 10 Home Build 19045 Compatibility:** Uses `S-1-5-32-573` (`Event Log Readers`) SID resolution, `wevtutil.exe`, `auditpol.exe`, and PowerShell 5.1 `ScheduledTasks` directly (does not depend on `gpedit.msc` / `secpol.msc` / `lusrmgr.msc`).
- **Channel Access:** Grants read-only (`0x1`) SDDL ACE `(A;;0x1;;;S-1-5-19)` strictly where needed, backs up original channel SDDLs to `C:\ProgramData\SOCPrime\config\original_channel_sddls.json`, and tests real `Get-WinEvent` reads AS `NT AUTHORITY\LOCAL SERVICE` before finishing. Never grants log-clear (`0x4`) or write (`0x2`) permissions.
- **Sysmon Missing Handling:** If `Microsoft-Windows-Sysmon/Operational` is absent on the VM, installation explicitly reports it as **UNAVAILABLE** and never fabricates Sysmon events.
- **Token Security:** Bearer token is encrypted via Windows DPAPI (`collector.token.dpapi`) inside `C:\ProgramData\SOCPrime\config\` with NTFS inheritance removed (zero standard-user access).
- **Transport:** Supports HTTPS with TLS 1.2 and SHA-256 certificate pinning against the Kali host-only listener.

---

## 2. VirtualBox File Transfer & Kali Linux Setup

### On Kali Linux Host
1. Verify or configure VirtualBox host-only network `vboxnet0` (`192.168.56.1/24`) and attach Adapter 2 to the powered-off VM:
   ```bash
   VBoxManage hostonlyif create
   VBoxManage hostonlyif ipconfig vboxnet0 --ip 192.168.56.1 --netmask 255.255.255.0
   VBoxManage modifyvm "window10" --nic2 hostonly --hostonlyadapter2 vboxnet0
   ```
2. Allow only host-only adapter traffic to collector port `8001`:
   ```bash
   sudo ufw allow in on vboxnet0 to 192.168.56.1 port 8001 proto tcp comment "SOC Prime Collector"
   sudo ufw enable
   ```
3. Optionally generate self-signed TLS cert (recommended) and start the entire Kali server + UI in one command:
   ```bash
   ./scripts/generate_collector_cert.sh 192.168.56.1
   ./scripts/start_kali_monitor.sh
   ```
   Then open **`http://127.0.0.1:5173`** in your Kali browser (`Live Monitoring`).

### Transfer ZIP to Windows 10 VM
- Copy `SOC-Prime-Windows-Sensor.zip` via VirtualBox **Shared Folders** (or shared optical/clipboard transfer) onto the Windows Desktop and extract all files.

---

## 3. One-Click Installation & Lifecycle Controls

| File | Action | Elevation Required? |
|---|---|---|
| `INSTALL-AND-START.bat` | Interactive setup wizard, permission check, background install & start | Once (single UAC) |
| `START-MONITORING.bat` | Start background collector task | No (unless Task Scheduler denies; UAC fallback) |
| `STOP-MONITORING.bat` | Stop collector safely without deleting evidence or checkpoints | No (unless Task Scheduler denies; UAC fallback) |
| `MONITOR-STATUS.bat` | Check server health, last TX time, checkpoints, CPU/RAM usage, and logs | **No** |
| `UNINSTALL.bat` | Remove SOC Prime tasks, scripts, DPAPI token; restore channel SDDLs | Once (UAC) |

---

## 4. Known Limitations & Mandatory VM Verification

Linux unit tests cannot certify Windows 10 Home Build 19045 runtime execution. Verify inside the VM:
1. Double-click `INSTALL-AND-START.bat` + UAC completion.
2. `NT AUTHORITY\LOCAL SERVICE` read access across `Security`, `Microsoft-Windows-Sysmon/Operational` (when Sysmon installed), `Microsoft-Windows-PowerShell/Operational`, and `System`.
3. Genuine Windows events appearing in Kali Live Monitoring (`http://127.0.0.1:5173/monitoring`).
4. Invalid token (`401`/`403`) rejection, Kali server offline/reconnect recovery without event loss, reboot auto-start, and clean uninstall leaving Sysmon untouched.
