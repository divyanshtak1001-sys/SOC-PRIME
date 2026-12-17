# SOC Prime — P2 TLS Certificate Discovery & Installer Validation Evidence

> **Date:** 2026-12-09 · **Branch:** `feat/p2-p9-completion`
> **Collector TLS Endpoint:** `https://192.168.56.1:8001/api/v1/ready`
> **Collector Certificate SHA-256 Pin:** `6CB6EAACCCBB80C1AD122670301F1E7B558DB959F53B6CB15E017A22C2A8B82C`
> **Sensor Package (`SOC-Prime-Windows-Sensor.zip`):** `SHA256: 7edce80e0717cb89877ba9f41bb4e69b027fe025fb095ad44a4cc4bfc8fdf9a9`

---

## 1. Root Cause of Previous Windows Installer Failure

1. **PowerShell Closure Scope Bug in `Get-ServerCertSha256` (`common.ps1`):**
   - `Get-ServerCertSha256` previously attached `[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { ... $capturedPin = ... }.GetNewClosure()`.
   - In Windows PowerShell 5.1, `.GetNewClosure()` binds variables in a child dynamic module scope; assigning `$capturedPin` inside the callback mutated the closure's private copy, leaving the caller's `$capturedPin` as `$null`.
2. **Insecure HTTP Downgrade Fallback (`setup-wizard.ps1`):**
   - Because `$capturedPin` returned `$null`, `setup-wizard.ps1` printed `Could not read HTTPS certificate on 192.168.56.1:8001` and offered plain HTTP fallback (`[Y/n, default: Y]`). Selecting HTTP against the TLS-enabled `:8001` listener caused `The underlying connection was closed: The connection was closed unexpectedly`.
3. **Unvalidated `collector_id` & `/api/v1/health` vs `/api/v1/ready`:**
   - Typing `Y` at the `Collector identifier` prompt was silently accepted as `collector_id: "Y"`.
   - Readiness previously targeted `/api/v1/health` instead of `/api/v1/ready`.

---

## 2. Repairs Implemented

- **TLS 1.2 `SslStream` Certificate Discovery (`common.ps1`):**
  - Replaced `.GetNewClosure()` with a pure C# 5 helper (`SocPrimeTlsHelper.ProbeServerCert`) using `TcpClient` (bounded timeout) + `SslStream` enforcing `SslProtocols.Tls12`.
  - Computes SHA-256 directly over `cert.GetRawCertData()` (DER-encoded certificate) and classifies failures (`timeout`, `connection_failed`, `tls_handshake_failed`, `missing_certificate`).
- **Thread-Safe Certificate Pin Enforcement (`common.ps1`, `collector/windows_collector.ps1`, `SOCPrime.SensorUtils.psm1`):**
  - `SocPrimeTlsHelper.SendPinnedRequest` / `SocPrimeCollectorTls.SendPinnedRequest` enforces `https://`, TLS 1.2, host match, and exact 64-hex SHA-256 certificate pinning on every request without trust-all validation or `.GetNewClosure()`.
- **Collector Readiness & No-Downgrade Wizard (`setup-wizard.ps1`, `install.ps1`, `start-sensor.ps1`, `status-sensor.ps1`):**
  - Targets `/api/v1/ready` (`Test-SocPrimeReadiness`), verifies `status == "ok"` and `ready == true`.
  - Requires explicit user confirmation (`Y`/`yes`/`accept` or matching 64-hex SHA-256) and rejects mismatches.
  - **Never falls back to plain HTTP**; on discovery/readiness/pin failure, halts with diagnostics and recovery guidance while preserving any existing `config.json`.
  - Validates `collector_id` via `Test-ValidCollectorId` (rejecting accidental `Y`/`N`/`1`/`2` inputs).
  - Replaced `$env:COMPUTERNAME` direct method calls with null-safe `[System.Environment]::MachineName`.

---

## 3. Verification Results (Executed `2026-12-09`)

| Check | Outcome | Evidence |
|---|---|---|
| Live TLS 1.2 Discovery (`pwsh` → `192.168.56.1:8001`) | **PASS** | `Success=True Protocol=Tls12 SHA256=6CB6EAACCCBB80C1AD122670301F1E7B558DB959F53B6CB15E017A22C2A8B82C` |
| Live Readiness (`/api/v1/ready`, valid pin) | **PASS** | `Ready=True Status=200` (`wal_mode=true`, `migration_version=884b4df0886f`, `collector_auth_configured=true`) |
| Live Wrong-Pin Rejection | **PASS** | `Ready=False ErrorType=tls_validation_failed` |
| Live Interactive Wizard Output | **PASS** | Rejected `collector_id='Y'`, accepted `win10-lab-vm-01`, wrote valid HTTPS pinned `config.json` |
| Automated Test Suite (`pytest`) | **67 passed, 0 failed** | 86.02% coverage; includes all 12 TLS/readiness/installer/heartbeat scenarios in `tests/test_p2_tls_and_installer.py` & `tests/test_windows_sensor_package.py` |
| Ruff & Mypy | **PASS** | `ruff format --check` (63 files), `ruff check`, `mypy trace_soc api tests` (35 files, 0 issues) |
| Sensor ZIP & SHA-256 Parity | **PASS** | `SOC-Prime-Windows-Sensor.zip` (`47599` bytes) `SHA256: 7edce80e0717cb89877ba9f41bb4e69b027fe025fb095ad44a4cc4bfc8fdf9a9` matches `.sha256` and repo source |

---

## 4. Remaining Human Gate (Windows 10 VM)

- Linux/Kali `pwsh` tests certify TLS 1.2 `SslStream`, pin enforcement, `/api/v1/ready`, wizard validation, and ZIP integrity, but **real Windows 10 Home Build 19045 execution (`INSTALL-AND-START.bat`, DPAPI `LOCAL SERVICE` token decryption, and live `Get-WinEvent` delivery)** must still be executed inside the `windows10` VM before marking P2 `VERIFIED COMPLETE`.
