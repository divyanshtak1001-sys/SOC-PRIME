# SOC Prime — Windows Telemetry Coverage & Permissions

> **Scope:** Native physical Windows 10/11 workstation (no VM required)
> **Execution Identity:** `NT AUTHORITY\LOCAL SERVICE` (least privilege; never `NT AUTHORITY\SYSTEM`)
> **Honest Scope:** Windows Event Logs capture audited OS, PowerShell, Defender, Task Scheduler, DNS Client, and optional Sysmon telemetry. This build does **not** ingest Pktmon captures, arbitrary kernel memory, full packet payloads, or unaudited registry reads.

---

## 1. Configured Event Channels & Availability Policy

| Channel | Required for P2? | Default Status on Win10 Home | Access Mechanism (`LOCAL SERVICE`) | Key Event IDs |
|---|---|---|---|---|
| `Security` | **Yes** | Present (requires auditpol for full IDs) | Scoped read-only SDDL `(A;;0x1;;;S-1-5-19)` only | `4624`, `4625`, `4634`, `4648`, `4672`, `4688`, `4689`, `4697`, `4698`, `4702`, `4719`, `4720`, `4728`, `4732`, `1102` |
| `System` | **Yes** | Present | Read-only SDDL `(A;;0x1;;;S-1-5-19)` | `7045`, `104` |
| `Application` | **Yes** | Present | Read-only SDDL `(A;;0x1;;;S-1-5-19)` | Provider-specific application events |
| `Microsoft-Windows-PowerShell/Operational` | **Yes** | Present (4104/4103 require policy) | Read-only SDDL `(A;;0x1;;;S-1-5-19)` | `4103`, `4104` |
| `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | **Optional** | Present when available; event detail depends on existing policy/configuration | Read-only SDDL `(A;;0x1;;;S-1-5-19)` when present | Firewall rule and connection events vary by Windows build/configuration |
| `Microsoft-Windows-DNS-Client/Operational` | **Optional** | Varies by Windows edition/configuration | Read-only SDDL when present | DNS client events vary by Windows build |
| `Microsoft-Windows-Sysmon/Operational` | **Optional** | Absent until Sysinternals Sysmon installed | Read-only SDDL `(A;;0x1;;;S-1-5-19)` when present; marked **UNAVAILABLE** if absent | `1`, `3`, `7`, `8`, `10`, `11`, `12`–`14`, `17`–`21`, `22` |
| `Microsoft-Windows-TaskScheduler/Operational` | **Optional** | Present on Win10 (Operational log may need enabling) | Read-only SDDL `(A;;0x1;;;S-1-5-19)` if present; skipped if absent | `106`, `140`, `141`, `200`, `201` |
| `Microsoft-Windows-Windows Defender/Operational` | **Optional** | Present when Windows Defender is active | Read-only SDDL `(A;;0x1;;;S-1-5-19)` if present; skipped if absent | `1006`–`1008`, `1116`–`1119`, `5001`, `5007` |

**Unavailable Channel Rule:** If an optional channel is unavailable, `install.ps1` records it under `unavailable_channels` in `C:\ProgramData\SOCPrime\state\public_info.json`, prints `[UNAVAILABLE]`, and continues collecting available channels without fabricating missing events.

---

## 2. Security Coverage by Activity Domain

- **Authentication & Privileges:** `Security` `4624` (logon), `4625` (failed logon), `4634` (logoff), `4648` (explicit credentials), `4672` (special privileges assigned).
- **Account & Group Changes:** `Security` `4720` (user created), `4728` / `4732` (security/local group membership changes).
- **Process Execution:** `Security` `4688` (requires `Process Creation` auditpol + `ProcessCreationIncludeCmdLine_Enabled = 1`) and `Sysmon` `1` (when Sysmon is installed).
- **PowerShell Script Activity:** `Microsoft-Windows-PowerShell/Operational` `4104` (ScriptBlock logging) and `4103` (Module logging).
- **Persistence (Services, Tasks, WMI):** `System` `7045` & `Security` `4697` (service install); `Security` `4698`/`4702` & `TaskScheduler` `106`/`140`/`141` (scheduled tasks); `Sysmon` `17`–`21` (named pipes & WMI filter/consumer/binding, when Sysmon is installed).
- **Defense Evasion / Tampering:** `Security` `1102` (audit log cleared), `System` `104` (system log cleared), `Security` `4719` (audit policy changed), `Windows Defender` `5001`/`5007`/`1116` (AV disabled/config changed/detection).
- **Network/DNS Event Telemetry:** Windows Firewall operational events are collected only when the channel is available and Windows emits records. Sysmon `3` (network connect) and `22` (DNS query) are collected only if Sysmon is present and configured. DNS Client events are collected only if that channel is available. These are event records, not packet capture.
- **Windows Filtering Platform:** Security `5156` connection events are available only when the host already audits Filtering Platform Connection; the installer does not change audit policy.

---

## 3. Audit Policies & Optional Prerequisites

To capture additional `4688`, `4624`/`4625`, `4697`/`4698`, `4719`, `4720`/`4732`, and `4103`/`4104` events:
1. Back up current audit policy before changes: `auditpol /backup /file:C:\ProgramData\SOCPrime\auditpol.backup.csv`
2. Enable `auditpol` subcategories: `Process Creation`, `Logon`, `Logoff`, `User Account Management`, `Security Group Management`, `Other Object Access Events`, `Security System Extension`, `Audit Policy Change`.
3. Enable `4688` command lines (`HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1`).
4. Enable PowerShell `ScriptBlockLogging` (`EnableScriptBlockLogging = 1`) and `ModuleLogging` (`EnableModuleLogging = 1`).
5. **Reversal:** Restore audit policy via `auditpol /restore /file:C:\ProgramData\SOCPrime\auditpol.backup.csv`; set registry DWORDs back to `0` if reverting.

The one-click installer does not enable these policies or alter Defender/Firewall settings.

---

## 4. Least-Privilege Sensor Permissions

- Service account: `NT AUTHORITY\LOCAL SERVICE` (`S-1-5-19`); it is not added to the broad `Event Log Readers` group.
- Channel SDDLs: Only strictly read-only (`0x1`) ACE `(A;;0x1;;;S-1-5-19)` is appended when missing; originals are backed up to `C:\ProgramData\SOCPrime\config\original_channel_sddls.json` and restored by `UNINSTALL.bat`. Write (`0x2`) and Clear (`0x4`) rights are never granted.
- NTFS ACLs under `C:\ProgramData\SOCPrime\`:
  - `collector\`: `SYSTEM`/`Administrators` Full, `LOCAL SERVICE` Read+Execute only.
  - `config\` (including `collector.token.dpapi`): `SYSTEM`/`Administrators` Full, `LOCAL SERVICE` Read only, zero access for standard `Users`.
  - `state\` & `logs\`: `SYSTEM`/`Administrators` Full, `LOCAL SERVICE` Modify, `Users` Read only.

---

## 5. Known Limitations & Unverified Windows Items

- Real `Get-WinEvent` XPath filtering, `EventRecordID` reset behavior after log clear/rotation, `4104` multi-fragment XML fields, and command-line/script truncation limits require validation on physical Windows.
- Pktmon capture and conversion to connection metadata are **not implemented**; no packet-level capture claim is made.
- Windows Defender and Firewall remain enabled; the installer does not change their settings.
