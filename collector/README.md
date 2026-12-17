# SOC Prime — Native Windows Event Collector

The PowerShell 5.1 collector runs on the monitored Windows machine as
`NT AUTHORITY\LOCAL SERVICE`. The all-in-one installer configures it to send genuine
Windows Event Log XML over pinned HTTPS to the backend at `127.0.0.1:8001`.

The collector polls configured channels, stores per-channel record checkpoints, advances
them only after backend acknowledgement, reports channel-clear/reset conditions, sends
health heartbeats, and retries temporary backend failures with bounded exponential
backoff. Sysmon and DNS Client channels are optional and are never represented as
available when absent.

## Collected channels

- `Security`: authentication and security audit events, when enabled by Windows policy.
- `System`: service and system events.
- `Microsoft-Windows-PowerShell/Operational`: script/module logging, when configured.
- `Microsoft-Windows-Sysmon/Operational`: process, network-connect, and DNS events only
  when Sysmon is already installed and configured.
- `Microsoft-Windows-DNS-Client/Operational`: Windows DNS client events when available.
- Task Scheduler and Windows Defender operational channels when present.

This is event-log monitoring, not packet capture. Pktmon ETL/PCAPNG ingestion is not
implemented in this build. The collector does not install drivers or alter firewall rules.

For the supported one-click deployment, use `RUN-SOC-PRIME.bat` from the extracted
all-in-one project. Lifecycle controls are `STOP-SOC-PRIME.bat` and
`UNINSTALL-SOC-PRIME.bat`. Standalone installer internals are documented in
`packaging/windows-sensor/README.md`.
