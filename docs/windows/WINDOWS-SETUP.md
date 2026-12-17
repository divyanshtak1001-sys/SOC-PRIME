# SOC Prime — Native Windows Setup

SOC Prime runs directly on the physical Windows 10/11 computer. No Windows VM, Kali
machine, VirtualBox network, firewall rule, or external telemetry endpoint is required.

## Prerequisites

- 64-bit Windows 10/11.
- Python 3.11 or later and Node.js 20.19+ or 22.12+ on `PATH`.
- Internet access for the first run to install pinned Python and npm packages.
- A user-writable extraction directory.

## Install and start

1. Extract `SOC-Prime-Windows-Install.zip` to a user-writable location, such as
   `%LOCALAPPDATA%\SOCPrime`.
2. Double-click `RUN-SOC-PRIME.bat`.
3. Approve the one-time UAC prompt. The installer configures the sensor as
   `NT AUTHORITY\LOCAL SERVICE`, stores its bearer token with DPAPI, and grants only
   the required read access to Windows event channels.
4. The dashboard opens at `http://127.0.0.1:5173/monitoring`.

The launcher creates a project-local Python environment, installs the locked Python and
UI dependencies, creates a self-signed loopback TLS certificate and certificate pin,
runs database migrations, starts the backend/dashboard, and registers the sensor task.
It also registers a limited current-user logon task to start and supervise the API/UI
stack after sign-in.
PowerShell runs with process-scoped `-ExecutionPolicy Bypass`; no global execution
policy changes are made. Both API listeners bind only to `127.0.0.1`.

Defender and Windows Firewall are left enabled. The installer does not install Sysmon,
packet-capture drivers, or alter firewall rules/audit policy.

## Verify real events

- The sensor status is available from `packaging\windows-sensor\MONITOR-STATUS.bat`.
- Operational logs: `C:\ProgramData\SOCPrime\logs\collector.log`.
- Check the channel availability report at
  `C:\ProgramData\SOCPrime\state\public_info.json`.
- Generate a genuine Windows event through normal OS use, then confirm it appears in the
  dashboard's live stream. Do not use test fixtures as proof of live monitoring.
- Network-connect and DNS events require Sysmon to be already installed/configured or
  the respective Windows event channel to be available.

**Packet capture status:** This package does not yet ingest Pktmon ETL/PCAPNG data.
It provides event-log telemetry only; no packet-level capture is verified.

## Stop and uninstall

- `STOP-SOC-PRIME.bat` stops the collector task and the local API/dashboard processes.
  Start again by double-clicking `RUN-SOC-PRIME.bat`.
- `UNINSTALL-SOC-PRIME.bat` removes the sensor task, installed scripts, and DPAPI token;
  approve UAC for this cleanup. It restores saved event-channel permissions. It preserves
  the extracted project and local SQLite database.

For support, inspect `.soc-prime\logs\` in the extracted folder and
`C:\ProgramData\SOCPrime\logs\` for sensor status and errors.
