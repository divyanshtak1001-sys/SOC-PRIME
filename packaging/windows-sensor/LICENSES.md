# SOC Prime Windows Sensor — Licenses & Component Attribution

The Windows Sensor deployment package (`SOC-Prime-Windows-Sensor.zip`) has **zero third-party runtime dependencies**. All endpoint execution relies exclusively on built-in Windows OS components:

1. **SOC Prime Sensor Scripts (`collector/*.ps1`, `installer/*.ps1`, `*.bat`)**
   - Part of the SOC Prime learning/research project repository.
2. **Windows PowerShell 5.1 & .NET Framework 4.x**
   - Built-in Microsoft Windows operating system components (`Get-WinEvent`, `System.Security.Cryptography.ProtectedData`, `System.Net.HttpWebRequest`, Task Scheduler COM/cmdlets). Subject to your Windows OS license.

## Central Kali Linux Server Components (Not Bundled in Windows Sensor ZIP)
On the Kali Linux host only, the SOC Prime backend uses pinned Python libraries including:
- FastAPI (MIT), Uvicorn (BSD-3-Clause), Pydantic v2 (MIT), SQLAlchemy (MIT), Alembic (MIT), defusedxml (PSF-2.0).
