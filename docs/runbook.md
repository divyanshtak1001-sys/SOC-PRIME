# SOC Prime — Operational Runbook

## Native Windows installation

1. Extract `SOC-Prime-Windows-Install.zip` to a user-writable directory.
2. Confirm Python 3.11+ and Node.js 20.19+ or 22.12+ are available on PATH.
3. Double-click `RUN-SOC-PRIME.bat` and approve its one-time UAC prompt.
4. Open `http://127.0.0.1:5173/monitoring` if the dashboard does not open automatically.

The launcher installs pinned Python and npm packages into the extracted project,
creates a loopback-only backend configuration and TLS pin, runs database migrations,
starts API/UI processes, and installs the collector scheduled task as
`NT AUTHORITY\LOCAL SERVICE`. The UAC approval authorizes the one-time scheduled-task
and event-log permission setup. A limited current-user logon task starts and supervises
the local API/UI stack. It does not disable Windows security controls.

## Verify genuine telemetry

- Check `C:\ProgramData\SOCPrime\logs\status.json` and `collector.log`.
- Check the collector status using `packaging\windows-sensor\MONITOR-STATUS.bat`.
- Confirm newly generated Windows events appear on the dashboard over its live SSE stream.
- Sysmon network events require Sysmon to be installed and configured beforehand.
- The current build does not ingest Pktmon captures and cannot verify live packet capture.

Do not treat synthetic fixtures or unit-test events as evidence of live monitoring.

## Stop and uninstall

- Double-click `STOP-SOC-PRIME.bat` to stop the sensor task and local API/dashboard
  processes. The install remains and can be restarted with `RUN-SOC-PRIME.bat`.
- Double-click `UNINSTALL-SOC-PRIME.bat` to stop the stack and remove the sensor task,
  copied collector, and protected token. Approve UAC for the uninstall. The SQLite
  database and extracted project directory are preserved.

## Development checks

```powershell
python -m pytest
python -m ruff check .
python -m mypy trace_soc api tests
```
