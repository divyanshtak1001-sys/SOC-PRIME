# SOC Prime — Component and License Attribution

The all-in-one Windows package contains the SOC Prime source, pinned Python requirements,
and locked UI dependencies. Third-party Python and npm packages are downloaded from their
configured package indexes during first start and are subject to their own licenses.
The package does not bundle third-party binaries or sensor drivers.

The Windows sensor uses built-in Microsoft Windows components including PowerShell 5.1,
Windows Event Log APIs, DPAPI, TLS, and Task Scheduler. Their use is subject to the
applicable Windows license.

See `requirements.txt`, `ui/package.json`, and `ui/package-lock.json` for the installed
dependency set. No network telemetry is sent to an AI provider by default.
