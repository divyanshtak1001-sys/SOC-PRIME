# SOC Prime Native Windows Sensor

This package is installed by the all-in-one Windows launcher in the project root.
It runs directly on the physical Windows 10/11 machine; no Windows VM or Kali host is
required. The FastAPI backend and dashboard are local services on `127.0.0.1`.

## Installation and permissions

1. Extract the complete `SOC-Prime-Windows-Install.zip` to a user-writable folder.
2. Double-click `RUN-SOC-PRIME.bat`.
3. Approve the single UAC prompt to install the scheduled sensor task and grant only the
   event-log read access required by `NT AUTHORITY\LOCAL SERVICE`.

The launcher creates a project-local Python environment, installs pinned dependencies,
creates a loopback TLS certificate and pin, generates a local collector token, applies
database migrations, starts the backend/dashboard, then installs and starts the sensor.
It does not change global PowerShell execution policy, Defender, Firewall, or firewall
rules. The token is stored under `C:\ProgramData\SOCPrime\config\` using DPAPI and
restrictive NTFS permissions.

## Collected data and limitations

The sensor forwards raw XML from available Windows Security, System, PowerShell,
Task Scheduler, Defender, Sysmon, and DNS Client event channels. Missing optional
channels are reported as unavailable; no synthetic events are generated.

Sysmon network-connect and DNS events are available only if Sysmon is already installed
and configured. This package does not install Sysmon or enable audit policies.
**Pktmon packet capture is not yet integrated with ingestion**, so the current build
does not claim to provide live packet capture or payload inspection. Event-based
connection telemetry is not equivalent to packet capture.

## Lifecycle

- `RUN-SOC-PRIME.bat`: start local backend, dashboard, and installed sensor.
- `STOP-SOC-PRIME.bat`: stop the sensor task and local backend/dashboard processes.
- `UNINSTALL-SOC-PRIME.bat`: stop the stack and remove the sensor task/scripts/token;
  the uninstaller restores saved event-channel permissions. The local database and
  project files remain unless the user removes them.

The backend and dashboard need Python 3.11+ and Node.js 20.19+ or 22.12+ on PATH.
Python and npm dependencies are installed into the extracted project only. Network
access is required for first-time dependency downloads.

## Verification status

Package structure and source-level tests do not prove Windows runtime behavior.
Installation, DPAPI, actual Windows Event Log access, live SSE display, and clean
uninstall still require validation on a physical Windows 10/11 machine. No claim of
successful live monitoring should be made until that test is completed.
