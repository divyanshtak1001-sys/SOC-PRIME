# SOC Prime — Complete Project Status Audit & Remaining Work Report

> **Audit Date:** 2026-12-09 · **Auditor Role:** Technical Audit (Read-Only)
> **Repository:** `/home/anonymous/Downloads/soc prime` · **Branch:** `main` · **HEAD:** `f6ff44b`
> **Audit Scope:** Repository, Git history, source code, tests, SQLite database, Kali host services, Windows sensor package, VM connectivity evidence, and UI pages. No source code, database, logs, or configuration were modified during this audit.

---

## A. Executive Summary

SOC Prime is currently at the **Phase P2/P3 Integration & Verification Gate** — specifically: **Backend foundation (P0–P1), Events/SSE API (P3 backend), and Live Monitoring UI shell (P3 frontend) are implemented and pass automated Linux tests**, while **real Windows 10 VM telemetry integration (P2 acceptance gate) has NOT succeeded and has never delivered a single event to Kali**, and **Phases P4–P8 (Detection, Threat Cases, AI Investigation & Claim Verification, Upload Pipeline, Evaluation) are completely unimplemented stubs**.

### What is genuinely complete
- **P0 Repository & Tooling Foundation:** Pinned Python dependencies (`requirements.txt`, `pip-audit`: 0 vulnerabilities), strict `mypy` (34 files, 0 issues), `ruff` lint & format (59 files formatted, 0 errors), CI workflow (`.github/workflows/ci.yml`), pre-commit config, and baseline docs.
- **P1 Core Normalization, Storage & Ingest API:** `EventStore` ABC + `SqliteEventStore` in SQLite WAL mode with 3 Alembic revisions at `head` (`884b4df0886f`), `defusedxml` XML parsing, `event_uid` & SHA-256 integrity checks, `POST /api/v1/ingest/events`, `POST /api/v1/ingest/raw-xml`, `POST /api/v1/collectors/heartbeat`, `POST /api/v1/collectors/checkpoint-reset`, constant-time bearer token auth, request-size limits, rate limiting, and quarantine storage — backed by 60 passing pytest tests (85.82% coverage) on synthetic fixtures.
- **P3 Backend Read/SSE API & Core Live UI:** `GET /api/v1/events`, `GET /api/v1/events/summary`, `GET /api/v1/events/{event_uid}`, `GET /api/v1/stream` (SSE with `Last-Event-ID` / `after_id` resume), `GET /api/v1/collectors`, and `GET /api/v1/collectors/quarantined` work and pass API tests. `Overview`, `LiveMonitoring`, and `Settings` connect to these real endpoints without fake data or `dangerouslySetInnerHTML`.

### What is partially implemented
- **P2 Windows Sensor Package & Host Integration:** Full PowerShell 5.1 collector (`collector/windows_collector.ps1`, 895 lines) and one-click least-privilege installer package (`packaging/windows-sensor/`, ZIP SHA-256 verified) exist, **but contain critical PowerShell 5.1 installer bugs in repo source** (BOM-less UTF-8 em-dashes causing parse failures, `wevtutil` terminating errors under `$ErrorActionPreference = "Stop"`, and `Set-StrictMode` property crashes) and **have zero real-VM execution evidence**.
- **P3 Frontend:** 3 pages (`Overview`, `LiveMonitoring`, `Settings`) are API-wired; 8 other pages exist as empty/static UI shells; `ui/src/lib/` is **untracked in Git**; zero frontend automated tests exist; and the UI has **11 pages** despite `SOC_PRIME_BUILD_SPEC.md` §14 capping V1 at **6 pages**.
- **P4 Decision Gate Only:** `docs/decisions/ADR-001-detection-backend.md` exists (choosing a native evaluator over pySigma), but zero detection code exists.
- **P9 Hardening Controls:** Security design docs (`threat_model.md`, `limitations.md`), `defusedxml`, size/rate limits, wildcard-bind prohibition, and dependency audits exist, while reporting, response-stub schema, UI/API session auth, and collector TLS certs are missing.

### What is NOT implemented
- **P4:** Detection engine (`trace_soc/detect/` is 1 line), rules `WIN-001`–`WIN-008` (`detections/` is empty), stateful correlation, PowerShell 4104 reassembly, alerts/findings persistence & APIs, backtesting.
- **P5:** Threat Case engine (`trace_soc/cases/` is 1 line), entity resolution, 4688↔Sysmon-1 linking, `case_evidence_snapshots`, case lifecycle & APIs.
- **P6:** LLM providers (`trace_soc/llm/` is 1 line), bounded read-only agent tools, claim verification, prompt-injection defense suite.
- **P7:** Upload pipeline (`trace_soc/ingest/` is 1 line), isolated `.evtx`/`.json`/`.csv` parsers, upload tracking.
- **P8:** Evaluation scenarios (`eval/scenarios/` is empty), sanitized real fixtures (`fixtures/sanitized/` is empty), metrics/baseline harness.
- **P9 Reporting:** Incident report generator (`trace_soc/reports/` is 1 line) and disabled `response_actions` stub.

### Biggest Current Blockers
1. **Kali & Windows VM Stack Currently Stopped:** At audit time (`2026-12-09`), `vboxnet0` is `DOWN`, VirtualBox VM `windows10` is `saved`, and ports `8000`/`8001`/`5173` are not listening (services shut down cleanly on `2026-12-03 21:12:57`).
2. **Zero Real Windows Telemetry Ever Ingested:** `soc_prime.db` has `0` rows in `events`, `0` in `quarantined_events`, `0` in `collector_notices`, and only 1 offline `kali-selftest` collector row. `logs/monitor.log` confirms **zero HTTP requests ever arrived from `192.168.56.101`**.
3. **PowerShell 5.1 Defects in Windows Sensor Installer Source:**
   - `packaging/windows-sensor/installer/setup-wizard.ps1` (L25, L96, L154), `status-sensor.ps1` (L15), `uninstall-sensor.ps1` (L22), and `lab/setup-windows-vm.ps1` (L22, L24) are **UTF-8 without BOM** and contain em-dash characters (`—`, UTF-8 `0xE2 0x80 0x94`). Windows PowerShell 5.1 decodes BOM-less files as Windows-1252, turning `0x94` into `”` (U+201D, treated as a closing quote delimiter) and causing **fatal script parse errors** before `config.json`, DPAPI tokens, or the scheduled task can be created.
   - `common.ps1` (`Get-ChannelSddl`, L178) invokes `& wevtutil gl $Channel 2>&1` while `install.ps1` sets `$ErrorActionPreference = "Stop"`, causing a terminating `NativeCommandError` when `Microsoft-Windows-Sysmon/Operational` is absent instead of reaching `if ($LASTEXITCODE -ne 0)`.
   - `common.ps1` enables `Set-StrictMode -Version Latest`, which breaks `install.ps1` when optional keys (`start_from_tail`, `auto_start`) are absent in `config.example.json`.
4. **Untracked Critical Frontend Files (`ui/src/lib/`):** `api.ts`, `format.ts`, `hooks.ts`, `types.ts` are still untracked in Git (`git ls-files ui/src/lib/` is empty), breaking a clean clone's frontend build.

### Operational Verdict
**SOC Prime is NOT operational yet — it is in P2/P3 host-to-VM integration and debugging.** The Kali backend/UI stack passes unit and API tests in isolation, but real end-to-end Windows endpoint collection has not occurred.

---

## B. P0–P9 Phase-by-Phase Completion Table

| Phase | Current Status | Estimated Completion | Verified Evidence | Remaining Work |
|---|---|---:|---|---|
| **P0 — Bootstrap** | VERIFIED COMPLETE | 95% | Repo layout, pinned deps (`requirements.txt`), `ruff check` & `ruff format --check` pass, `mypy trace_soc api tests` 0 errors (34 files), `pytest` 60/60 pass, `pip-audit` 0 vulns, CI + pre-commit present. | Commit `ui/src/lib/`, remove/ignore `MediaCreationTool.exe` & `Pasted image.png`, reconcile `README.md` / `runbook.md` / `architecture.md` (Next.js -> Vite React, port 8001). |
| **P1 — Storage & Ingest API** | VERIFIED COMPLETE | 90% | `EventStore` ABC + `SqliteEventStore` (WAL verified), 3 Alembic revisions (`884b4df0886f`), `defusedxml`, `event_uid`/SHA-256 validation, bearer token auth (`compare_digest`), size/rate limits, quarantine; 47 unit/API tests pass. | Add UI/session auth on `api/main.py` per Spec §8; add P4–P9 tables (`detections`, `alerts`, `threat_cases`, `case_evidence_snapshots`, `claims`, `uploads`, `response_actions`, etc.) in later phases. |
| **P2 — Lab & Windows Collector** | IMPLEMENTED BUT NOT VERIFIED | 55% | `windows_collector.ps1` (895L), `packaging/windows-sensor/`, `build_windows_sensor_zip.py`, `SOC-Prime-Windows-Sensor.zip` (SHA-256 OK), `lab/setup-windows-vm.ps1`, 25 P2 Python/package tests pass; Kali TCP `:8001` reachable from VM (`Test-NetConnection`). | Fix PS 5.1 UTF-8 BOM/em-dash parse bug, `wevtutil` terminating error under `ErrorActionPreference=Stop`, and `Set-StrictMode` property access; rebuild ZIP; run on Windows 10 VM; verify `LOCAL SERVICE` read access, DPAPI, heartbeat, real event ingest, `4104` / log clear / truncation / `EventRecordID` behavior; commit sanitized XML fixtures + equivalence tests. |
| **P3 — Events API & Live UI** | PARTIALLY IMPLEMENTED | 75% | `GET /events`, `/events/summary`, `/events/{uid}`, `/stream` (SSE), `/collectors`, `/collectors/quarantined` pass 4 API tests; `Overview`, `LiveMonitoring`, `Settings` compile (`tsc -b`, `oxlint` 0 errors, `npm audit` 0 vulns) with no `dangerouslySetInnerHTML`. | Verify live SSE & table rendering with real VM events; add UI unit/E2E tests (0 exist); fix stale labels in `Settings.tsx` & `DetectionAnalytics.tsx`; resolve 11-page vs 6-page spec conflict (§14); fix `SOC_PRIME_CORS_ORIGINS` (`3000` -> `5173`). |
| **P4 — Detection Engine** | NOT IMPLEMENTED | 5% | `docs/decisions/ADR-001-detection-backend.md` exists (decision gate documented). `trace_soc/detect/__init__.py` is 1 empty line; `detections/` has only `.gitkeep`. | Implement rule schema/loader, field mapper, native single-event & stateful evaluator, `WIN-001`–`WIN-008`, PowerShell 4104 reassembly, dedup/cooldown, `detections` & `alerts` tables + APIs, backtesting, positive/negative tests, wire `Alerts` & `Findings` UI. |
| **P5 — Threat Case Engine** | NOT IMPLEMENTED | 0% | `trace_soc/cases/__init__.py` is 1 empty line; no DB tables or APIs. `ThreatCases.tsx` & `AttackGraph.tsx` are empty UI shells. | Implement SID-keyed entity resolution, `accounts.yaml`/`assets.yaml` loader, Sysmon-1 ↔ Security-4688 probabilistic linker, `threat_cases` & `case_evidence_snapshots`, case merging, `/api/v1/cases` routes, wire UI. |
| **P6 — AI Investigation & Verification** | NOT IMPLEMENTED | 0% | `trace_soc/llm/__init__.py` is 1 empty line; only `config/routing.example.yaml` template and `.env` LLM keys exist. `Investigation.tsx` is static/empty. | Implement `LLMProvider` (Gemini SDK + Ollama HTTP), pseudonymizer, bounded read-only tool loop, strict Pydantic output schema, field-level `event_uid` claim verifier, prompt-injection defense & test suite, routing policy, `/investigate` & `/feedback` APIs. |
| **P7 — Upload Pipeline** | NOT IMPLEMENTED | 0% | `trace_soc/ingest/__init__.py` is 1 empty line; `python-evtx==0.8.1` pinned in `requirements.txt` (unused); `UploadAnalyze.tsx` is client-side validation only. | Implement isolated subprocess parser (`.evtx`, `.json`/`.jsonl`, `.csv` with mandatory TZ/column mapping), size/CPU/time/count limits, `uploads` table, `POST /api/v1/ingest/upload`, equivalence proof vs live mode, wire `UploadAnalyze.tsx`. |
| **P8 — Evaluation Framework** | NOT IMPLEMENTED | 0% | `eval/scenarios/`, `fixtures/synthetic/`, `fixtures/sanitized/` contain only `.gitkeep`. | Capture sanitized lab scenarios + public datasets (license-verified), build dev/held-out manifest splits, precision/recall/FP/latency/AI-vs-baseline/claim-validity/injection-resistance harness, wire `DetectionAnalytics.tsx`. |
| **P9 — Reports & Hardening** | PARTIALLY IMPLEMENTED | 30% | `docs/threat_model.md`, `docs/limitations.md`, `defusedxml`, size/rate limits, wildcard-bind guard, `pip-audit` & `npm audit` clean. `trace_soc/reports/__init__.py` is 1 empty line; `Reports.tsx` is empty. | Implement evidence-verified incident report generator & export, disabled `response_actions` stub, UI session auth, optional collector TLS cert setup/documentation, content secret-scanning, and final `README.md` with measured lab results. |

---

## C. Layer-by-Layer Assessment

| Layer | Code Exists? | Tested? | Integrated / Real-VM Verified? | Concrete Gaps & Findings |
|---|---|---|---|---|
| **Collect** | Yes (`collector/windows_collector.ps1`, `packaging/windows-sensor/`) | Python packaging invariants only (2 tests); **0 PowerShell runtime tests** | **NOT verified on VM** | PS 5.1 BOM/em-dash parse bug in `setup-wizard.ps1`/`status-sensor.ps1`/`uninstall-sensor.ps1`/`lab/setup-windows-vm.ps1`; `wevtutil` terminates under `ErrorActionPreference=Stop`; `Set-StrictMode` crashes on missing optional config keys; `Get-WinEvent` XPath, DPAPI under `LOCAL SERVICE`, and `1102`/`104` resets untested on real Windows 10. |
| **Normalize** | Yes (`trace_soc/normalize.py`, `schema.py`, `timeutil.py`, `uid.py`) | Yes (unit tests on synthetic XML/JSON; `normalize.py` coverage 58%) | **Not verified on real Windows XML** | `normalize_wazuh()` has lower coverage; real Windows 10 XML/Sysmon/4104 truncation (`truncated` flag) unverified against real VM captures. |
| **Store** | Yes (`trace_soc/store/base.py`, `sqlite.py`, `models.py`, 3 Alembic migrations) | Yes (8 store tests + API tests; `sqlite.py` 90% coverage) | **Verified empty on live DB** (`0` events) | Only 4 application tables exist (`events`, `quarantined_events`, `collectors`, `collector_notices`); 14+ spec §6.5 tables (`detections`, `alerts`, `threat_cases`, `case_evidence_snapshots`, etc.) absent. |
| **Read API** | Yes (`api/routers/events.py`, `collectors.py`, `health.py`) | Yes (4 tests in `test_events_api.py` + `test_p2_normalize_and_collector.py`) | **Verified on Kali localhost (empty DB)** | No UI/session auth on `api/main.py`; `events.py` missing `rule` filter (pending P4); `SSE /stream` currently streams events only (not alerts yet). |
| **Live UI** | Yes (`ui/src/`, 11 pages, Vite + React 19 + TS) | `oxlint` (0 errors, 4 warnings) + `tsc -b` (0 errors); **0 UI tests** | **Partially wired (`Overview`, `LiveMonitoring`, `Settings`)** | `ui/src/lib/` untracked in Git; 8 pages are unbacked shells; 11 pages exceed §14's 6-page limit; stale UI text in `Settings.tsx` & `DetectionAnalytics.tsx`; live rendering with real VM events unverified. |
| **Detection** | No (`trace_soc/detect/__init__.py` empty; `ADR-001` only) | None | Not integrated | Missing rule YAML loader, `WIN-001`–`WIN-008`, stateful correlation, 4104 reassembly, backtesting, rule health. |
| **Alerting** | No | None | Not integrated | Missing `detections`/`alerts` tables, dedup keys, cooldowns, `/api/v1/alerts`, `/api/v1/findings`, `/api/v1/rules`. |
| **Cases** | No (`trace_soc/cases/__init__.py` empty) | None | Not integrated | Missing entity resolution, 4688↔Sysmon-1 linking, `case_evidence_snapshots`, case merge, `/api/v1/cases`. |
| **AI Investigation** | No (`trace_soc/llm/__init__.py` empty) | None | Not integrated | Missing Gemini/Ollama providers, pseudonymization, bounded read-only tool loop, routing policy enforcement, run logging. |
| **Claim Verification** | No | None | Not integrated | Missing `fact_claims` field-level matcher against `event_uid`, multi-event process-tree verifier, unsupported-claim rejection. |
| **Upload** | No (`trace_soc/ingest/__init__.py` empty) | None (`python-evtx` untested) | Not integrated | Missing isolated subprocess parser, `.evtx`/`.json`/`.csv` handlers, upload limits, `uploads` table, `POST /api/v1/ingest/upload`. |
| **Evaluation** | No (`eval/scenarios/` empty) | None | Not integrated | Missing scenario manifests, ground truth, dev/held-out splits, rules-only baseline, injection/latency metrics. |
| **Reports** | No (`trace_soc/reports/__init__.py` empty) | None | Not integrated | Missing report generator/export and disabled `response_actions` stub. |
| **Security Hardening** | Partial | Auth/size/rate tests + `pip-audit`/`npm audit` | Partial | Strong ingest boundary (`401`/`403`, `413`, `429`, `defusedxml`, dual-listener, no `0.0.0.0`); missing UI session auth, active collector TLS cert (`.certs/` absent), `ufw` state unverified without sudo, `SOC_PRIME_CORS_ORIGINS` set to `:3000`. |

---

## D. Windows VM Integration & Live Host Status

### 1. Current Kali Host State (Observed `2026-12-09`)

| Check | Observed State | Notes |
|---|---|---|
| `vboxnet0` interface | `DOWN` (configured `192.168.56.1/24` in VirtualBox) | VirtualBox host-only adapter is currently down because VM is saved/off. |
| `windows10` VM (`VBoxManage`) | `VMState="saved"`, `nic1="nat"`, `nic2="hostonly"` | Not currently running. |
| Port `8000` (`api.main:app`) | Not listening | Last ran `2026-12-03 19:13`–`21:12` via `scripts/start_kali_monitor.sh`. |
| Port `8001` (`api.collector_app:collector_app`) | Not listening | Last ran `2026-12-03 19:13`–`21:12`. |
| Port `5173` (`ui` Vite dev server) | Not listening | Last ran `2026-12-03 19:13`–`21:12`. |
| `.env` configuration | Present; `SOC_PRIME_SECRET_KEY` (64 chars) & `SOC_PRIME_COLLECTOR_TOKEN` (64 chars) set; `SOC_PRIME_COLLECTOR_HOST=192.168.56.1`; `SOC_PRIME_COLLECTOR_PORT=8001` | **Anomaly:** `SOC_PRIME_CORS_ORIGINS=["http://localhost:3000"]` (currently bypassed by Vite `/api` proxy, but mismatches `:5173`). `SOC_PRIME_GEMINI_API_KEY` is empty (`LLM_PROVIDER=ollama`). |
| `soc_prime.db` | Exists, WAL mode active, Alembic at `884b4df0886f (head)` | **`events`: 0 rows**, `quarantined_events`: 0 rows, `collector_notices`: 0 rows, `collectors`: 1 row (`collector_id='kali-selftest'`, `last_seen_utc='2026-12-03 12:00:54.999212'`). |
| `logs/monitor.log` | 578 lines (`2026-12-03 19:13`–`21:12`) | Shows clean shutdown; **zero requests from `192.168.56.101`**, only `127.0.0.1` UI polling and local `192.168.56.1` health/401 self-tests. |
| `scripts/start_kali_monitor.sh` | Valid and matches current repo | Runs `alembic upgrade head`, `api.main:app` on `127.0.0.1:8000`, `api.collector_app:collector_app` on `192.168.56.1:8001`, and `ui` Vite on `127.0.0.1:5173`. |

### 2. 15-Point Windows VM Integration Checklist

> **Verdict:** **NO real Windows telemetry currently reaches Kali.**

| # | Integration Check | Current Status | Evidence / Basis |
|---:|---|---|---|
| 1 | Windows has correct host-only IP (`192.168.56.101`) | **HISTORICALLY VERIFIED (NEEDS RE-CHECK)** | `docs/evidence/P2-REAL-VM-VALIDATION.md` recorded `Ethernet 2 = 192.168.56.101`; VM is currently `saved`. |
| 2 | Kali listening on `192.168.56.1:8001` | **CURRENTLY STOPPED** | `ss -lntp` empty on `2026-12-09`; needs `./scripts/start_kali_monitor.sh`. |
| 3 | Windows `config.json` has `http://192.168.56.1:8001` | **UNVERIFIED / LIKELY MISSING** | Repo templates now default to `http://192.168.56.1:8001`, but `setup-wizard.ps1` fails to parse in PS 5.1. |
| 4 | `C:\ProgramData\SOCPrime\config\config.json` exists | **UNVERIFIED (WINDOWS)** | Requires inspection inside Windows VM. |
| 5 | `C:\ProgramData\SOCPrime\config\collector.token.dpapi` exists | **UNVERIFIED (WINDOWS)** | Previously reported missing; blocked by installer parse/native-command bugs. |
| 6 | Scheduled task `SOCPrimeCollector` installed | **UNVERIFIED (WINDOWS)** | Previously reported missing; requires `Get-ScheduledTask` in VM. |
| 7 | Scheduled task `SOCPrimeCollector` running | **NOT VERIFIED** | Requires `Get-ScheduledTask` in VM. |
| 8 | Collector PowerShell process exists | **NOT VERIFIED** | Requires `Get-CimInstance Win32_Process` in VM. |
| 9 | Heartbeat reaching Kali | **FAILED / NOT OCCURRED** | `soc_prime.db` `collectors` only has `kali-selftest`; `monitor.log` has 0 calls from `192.168.56.101`. |
| 10 | Actual Windows Event Logs being collected | **NOT VERIFIED** | Requires `C:\ProgramData\SOCPrime\logs\collector.log` & `status.json` inspection in VM. |
| 11 | Actual events reaching `POST /api/v1/ingest/raw-xml` | **FAILED / NOT OCCURRED** | `monitor.log` shows 0 VM ingest requests. |
| 12 | Events persisted in SQLite (`soc_prime.db`) | **FAILED / NOT OCCURRED** | `events` table has **0 rows**. |
| 13 | Real events returned by `GET /api/v1/events` | **NOT VERIFIED WITH REAL DATA** | API works on test fixtures, returns `[]` on live DB. |
| 14 | Real events appearing in `GET /api/v1/stream` (SSE) | **NOT VERIFIED WITH REAL DATA** | SSE works on test fixtures; 0 live events streamed. |
| 15 | Real events visible in Live Monitoring UI | **NOT VERIFIED WITH REAL DATA** | Dashboard renders empty state only. |

### 3. Root-Cause Analysis of Previously Encountered Windows Installer Failures

Inspection of `packaging/windows-sensor/` and `SOC-Prime-Windows-Sensor.zip` confirmed **exact code-level root causes in the current repository** (not merely an old extracted copy — a freshly built ZIP from current `HEAD` still fails):

1. **PowerShell 5.1 UTF-8 BOM & Em-Dash Parse Failure:**
   - `setup-wizard.ps1` (L25, L96, L154), `status-sensor.ps1` (L15), `uninstall-sensor.ps1` (L22), and `lab/setup-windows-vm.ps1` (L22, L24) are saved as UTF-8 **without BOM** (`bom=False`) and contain Unicode em-dash `—` (`0xE2 0x80 0x94`).
   - Windows PowerShell 5.1 reads BOM-less `.ps1` files as Windows-1252, decoding `0x94` as `”` (U+201D, parsed by PowerShell as a string quote delimiter). That breaks string termination and causes immediate parser errors.
2. **`wevtutil.exe` Terminating Error on Missing Sysmon Channel:**
   - `install.ps1` (L28) sets `$ErrorActionPreference = "Stop"`, then calls `Get-ChannelSddl -Channel $ch` (`common.ps1` L178).
   - `Get-ChannelSddl` runs `& wevtutil gl $Channel 2>&1`. When `Microsoft-Windows-Sysmon/Operational` is not installed, `wevtutil` writes to stderr, which `2>&1` converts into a PowerShell `ErrorRecord`. Under `$ErrorActionPreference = "Stop"`, PowerShell 5.1 throws a terminating `NativeCommandError` before reaching `if ($LASTEXITCODE -ne 0)`.
3. **`Set-StrictMode -Version Latest` Property Crashes:**
   - `common.ps1` (L6) sets `Set-StrictMode -Version Latest` globally for dot-sourcing callers (`install.ps1`, `status-sensor.ps1`).
   - Accessing `$cfg.start_from_tail` (L253) or `$cfg.auto_start` (L314) when `config.example.json` is used (or accessing `$LASTEXITCODE` on L68 before native command invocation) can throw `PropertyNotFoundException` / unset-variable errors.
4. **Cascade Effect:** Because `install.ps1` aborts at step `[2/7]` (`setup-wizard.ps1` / `Get-ChannelSddl`), `config.json`, `collector.token.dpapi` (step `[4/7]`–`[5/7]`), and `SOCPrimeCollector` (step `[7/7]`) are never created.

---

## E. Frontend Functionality Audit

`ui/src/App.tsx` currently defines **11 pages/routes** (exceeding the **6-page maximum** in `SOC_PRIME_BUILD_SPEC.md` §14). No `dangerouslySetInnerHTML` exists anywhere in `ui/src/`. No fake metrics, mock alerts, or hardcoded cases are rendered.

| Page / Route | Classification | API Wiring | Issues / Observations |
|---|---|---|---|
| `Overview` (`/`) | **Connected to Real API** | `api.health()`, `api.listCollectors()`, `api.eventsSummary(15)` | Shows real counts/charts (`0` when empty); shows `"—"` + `"pending"` for Alerts & Open Cases. |
| `LiveMonitoring` (`/monitoring`) | **Connected to Real API** | `api.listCollectors()`, `api.listQuarantined(100)`, `api.listEvents()`, `EventSource(api.streamUrl())` | Complete table, filters, UTC/Local TZ selector, raw XML drawer, quarantine drawer. Not yet verified against real VM events. |
| `Settings` (`/settings`) | **Partially Connected (Stale Text)** | `api.health()` | **Bug:** Lists `Event query / search API` as `false` (red X) even though `/events` and `/stream` are implemented. |
| `UploadAnalyze` (`/upload`) | **Local Client Validation / Placeholder** | None | Validates extensions/50MB size & CSV column mapping UI locally, then queues locally; no backend upload API exists. |
| `Alerts` (`/alerts`) | **Empty State + Local UX Shell** | None | Full sorting/filtering/pinning/drawer code over `useState([])`; awaits P4 alerts API. |
| `ThreatCases` (`/cases`) | **Empty State + Local UX Shell** | None | Full table/drawer/evidence/AI split types & JSX over `useState([])`; awaits P5 cases API. |
| `AttackGraph` (`/attack-graph`) | **Empty State + Dagre Renderer Shell** | None | Interactive SVG/Dagre graph renderer awaits backend graph/case data; shows empty state. |
| `Investigation` (`/investigation`) | **Static Workflow + Empty State** | None | Displays static workflow steps, badge legend, read-only tool list, and empty investigations state. |
| `DetectionAnalytics` (`/analytics`) | **Empty State (Stale Text)** | None | **Bug:** States *"the event query API, which the backend does not expose yet"* (stale). |
| `Findings` (`/findings`) | **Empty State** | None | Honest empty state awaiting P4 `trace_soc/detect`. |
| `Reports` (`/reports`) | **Empty State** | None | Honest empty state awaiting P9 `trace_soc/reports`. |

**Critical Git Finding:** `ui/src/lib/` (`api.ts`, `format.ts`, `hooks.ts`, `types.ts`) is **untracked** (`git ls-files ui/src/lib/` returns nothing) despite `.gitignore` being fixed locally.

---

## F. Testing & Build Audit (Executed `2026-12-09`)

| Check | Command | Result | Details / Coverage Gaps |
|---|---|---|---|
| **Backend Unit & API Tests** | `.venv/bin/python -m pytest --cov=trace_soc --cov=api --cov-report=term-missing` | **60 passed, 0 failed, 0 skipped** (1.13s) | Total coverage **85.82%** (threshold 80%). Breakdown: `test_api_ingest.py` (13), `test_bootstrap.py` (1), `test_events_api.py` (4), `test_p2_normalize_and_collector.py` (24), `test_schema_integrity.py` (8), `test_store_sqlite.py` (8), `test_windows_sensor_package.py` (2). **Gaps:** `normalize.py` 58%, `dependencies.py` 79%, 0 PowerShell execution tests, 0 real `.evtx` tests, 0 detection/case/LLM/upload/report tests (modules are 1-line stubs). |
| **Python Lint (Ruff)** | `.venv/bin/ruff check trace_soc api tests scripts` | **Passed (0 errors)** | Clean. |
| **Python Format (Ruff)** | `.venv/bin/ruff format --check .` | **Passed (59 files formatted)** | Clean. |
| **Python Types (Mypy strict)** | `.venv/bin/mypy trace_soc api tests` | **Passed (0 issues in 34 files)** | Clean. |
| **Python Vuln Audit** | `.venv/bin/pip-audit -r requirements.txt` | **Passed (0 known vulnerabilities)** | Clean. |
| **Frontend Lint (`oxlint`)** | `cd ui && npm run lint` | **0 errors, 4 warnings** | Warnings in `hooks.ts` (`use-memo`), `AttackGraph.tsx` (`only-export-components`), `LiveMonitoring.tsx` (`set-state-in-effect`). |
| **Frontend Typecheck (`tsc`)** | `cd ui && npx tsc -b --noEmit` | **Passed (0 errors)** | Clean. |
| **Frontend Vuln Audit** | `cd ui && npm audit` | **Passed (0 vulnerabilities)** | Clean. |
| **Frontend Tests** | — | **NOT CONFIGURED / 0 tests** | `ui/package.json` has no `test` script (no Vitest or Playwright configured). |
| **Real Windows VM E2E** | — | **NOT VERIFIED** | Zero Windows VM telemetry ingested; `SOC-Prime-Windows-Sensor` installer untested end-to-end on Windows 10. |

---

## G. Remaining Tasks (Priority Order)

1. **TASK-01 [Critical | P2] — Fix PowerShell 5.1 Installer & Encoding Defects in Sensor Source**
   - *Objective:* Replace non-ASCII em-dashes (`—`) with ASCII `-` (and/or save `.ps1` with UTF-8 BOM) in `setup-wizard.ps1`, `status-sensor.ps1`, `uninstall-sensor.ps1`, `lab/setup-windows-vm.ps1`; wrap `wevtutil` in `common.ps1` (`Get-ChannelSddl`) with local `$ErrorActionPreference = "Continue"` inside `try/catch`; safely guard optional JSON properties under `Set-StrictMode -Version Latest` in `install.ps1` & `status-sensor.ps1`; rebuild ZIP via `scripts/build_windows_sensor_zip.py`.
   - *Files:* `packaging/windows-sensor/installer/{common,install,setup-wizard,status-sensor,uninstall-sensor}.ps1`, `lab/setup-windows-vm.ps1`, `SOC-Prime-Windows-Sensor.zip(.sha256)`.
   - *Dependencies:* None.
   - *Expected Result:* Fresh ZIP parses cleanly on Windows PowerShell 5.1 and handles absent Sysmon gracefully.
   - *Acceptance & Test:* Rebuild ZIP, transfer to VM, run `INSTALL-AND-START.bat` cleanly to `exit 0` with `SOCPrimeCollector` running as `NT AUTHORITY\LOCAL SERVICE`.

2. **TASK-02 [Critical | P2/P3] — Complete Real Windows 10 VM Integration & P2 Acceptance Gate**
   - *Objective:* Boot `windows10` VM, bring up `vboxnet0` (`192.168.56.1`), start Kali stack (`scripts/start_kali_monitor.sh`), install sensor, verify `LOCAL SERVICE` read access, DPAPI token, heartbeat, real `Security` (4625/4624/4688) + `PowerShell` (4104) + `System` event collection, SQLite persistence, SSE stream, and Live Monitoring UI rendering; capture & sanitize real XML fixtures into `fixtures/sanitized/` and verify `UNVERIFIED` items #1–#6 (Spec §19); document in `docs/evidence/P2-REAL-VM-VALIDATION.md` & `REAL-TIME-VM-CONNECTION.md`.
   - *Files:* `fixtures/sanitized/`, `tests/test_p2_normalize_and_collector.py`, `docs/evidence/`.
   - *Dependencies:* TASK-01.
   - *Acceptance & Test:* Real VM events visible in `/api/v1/events`, `/api/v1/stream`, and `http://127.0.0.1:5173/monitoring`; zero duplicates on re-send; sanitized XML equivalence tests pass.

3. **TASK-03 [High | P0/P3] — Clean Up Git Hygiene, Untracked `ui/src/lib/`, CORS & Doc Mismatches**
   - *Objective:* Track `ui/src/lib/*`, remove `MediaCreationTool.exe` from repo root (or gitignore), reconcile stale docs (`README.md`, `docs/runbook.md`, `docs/architecture.md`, `collector/README.md`, `docs/windows/WINDOWS-SETUP.md`), fix stale UI copy (`Settings.tsx`, `DetectionAnalytics.tsx`), align `SOC_PRIME_CORS_ORIGINS` with `:5173`, and decide/reconcile the 11-page vs 6-page UI spec limit (§14).
   - *Dependencies:* None (can follow TASK-02 before P4 commit).
   - *Acceptance & Test:* Clean `git status` on fresh clone builds UI (`npm run build`) and passes CI checks.

4. **TASK-04 [High | P4] — Implement Deterministic Detection Engine (`WIN-001`–`WIN-008`)**
   - *Objective:* Per `ADR-001`, implement `trace_soc/detect/` (rule loader, Sigma-shaped field mapper, single-event & stateful threshold/distinct_count/sequence evaluator, PowerShell 4104 reassembly with 30s timeout, dedup/cooldown), `detections/WIN-001`..`WIN-008`, Alembic migration for `detections` & `alerts` & `rules`, `/api/v1/alerts`, `/api/v1/rules`, `/api/v1/rules/{id}/backtest`, positive/negative rule tests, and wire `Alerts.tsx`/`Findings.tsx`.
   - *Dependencies:* TASK-02.
   - *Acceptance & Test:* Fake `WINWORD.EXE` spawning PowerShell fires `WIN-001` identically on live & upload inputs; all 8 rule pos/neg tests pass in pytest.

5. **TASK-05 [High | P5] — Implement Threat Case Engine & Evidence Snapshots**
   - *Objective:* Implement `trace_soc/cases/` (SID-keyed entity resolution, `accounts.yaml`/`assets.yaml` context loader, Sysmon-1 ↔ Security-4688 linking, case creation/update/merge, `case_evidence_snapshots`), Alembic migration (`threat_cases`, `case_events`, `entities`, `case_entities`, `case_evidence_snapshots`, `accounts`, `assets`), `/api/v1/cases` routes, and wire `ThreatCases.tsx` / `AttackGraph.tsx`.
   - *Dependencies:* TASK-04.
   - *Acceptance & Test:* One attack sequence produces one evolving case; evidence snapshots remain verifiable after source event deletion.

6. **TASK-06 [High | P6] — Implement AI Investigation Layer, Routing Policy & Claim Verifier**
   - *Objective:* Verify Gemini SDK/model/data-use terms & Ollama structured-output capability; implement `trace_soc/llm/` (`LLMProvider` for Gemini & Ollama, pseudonymizer, bounded 8-step read-only tool loop, `config/routing.yaml` policy, strict Pydantic output schema, field-level `event_uid` + multi-event claim verifier, prompt-injection delimiting/escaping), Alembic tables (`investigation_runs`, `claims`, `claim_evidence`, `analyst_feedback`), `/api/v1/cases/{id}/investigate`, `/investigations/{id}`, `/cases/{id}/feedback`.
   - *Dependencies:* TASK-05.
   - *Acceptance & Test:* Tests prove unsupported fact claims are rejected; prompt-injection test suite results recorded; investigation run metadata persisted.

7. **TASK-07 [Medium | P7] — Implement Isolated Upload Pipeline (`.evtx`, `.json`, `.csv`)**
   - *Objective:* Implement `trace_soc/ingest/` (subprocess-isolated parsers using `python-evtx`, JSON/Wazuh, strict CSV with mandatory user-supplied timezone, CPU/RAM/time/size/count limits), `uploads` table, `POST /api/v1/ingest/upload`, wire `UploadAnalyze.tsx`, test `python-evtx` against real `.evtx` fixtures (UNVERIFIED #9), prove identical normalization & detection vs live mode.
   - *Dependencies:* TASK-04 (and TASK-05 for upload-mode case isolation).
   - *Acceptance & Test:* Real `.evtx` + `.jsonl` + `.csv` uploads produce identical `event_uid` and alerts as live XML; oversized/malformed/no-TZ CSVs rejected.

8. **TASK-08 [Medium | P8] — Implement Evaluation Harness, Scenarios & Metrics**
   - *Objective:* Build `eval/` scenario manifests (`eval/scenarios/*.yaml`), download scripts (with license verification) for public datasets, 200+ dev/held-out cases, reproducible CLI producing precision, recall, FP/rule, latency, AI-vs-rules-only baseline, claim validity, injection resistance, Gemini vs Ollama metrics, failure list, and wire `DetectionAnalytics.tsx`.
   - *Dependencies:* TASK-04, TASK-05, TASK-06, TASK-07.
   - *Acceptance & Test:* Single command reproduces evaluation report + failure list.

9. **TASK-09 [Medium | P1/P9] — Incident Reports, Disabled Response Stub, Auth & Final Hardening**
   - *Objective:* Implement `trace_soc/reports/` (verified incident report generator + export + "what evidence does not show") and `response_actions` disabled stub; add UI/API session auth (`SOC_PRIME_SECRET_KEY`) per Spec §8; add frontend automated tests (Vitest/Playwright); add optional TLS cert walkthrough & content secret scanning; finalize `README.md` with measured lab results and honest limitations.
   - *Dependencies:* TASK-06, TASK-08.
   - *Acceptance & Test:* End-to-end alert→case→investigation→claim-check→report succeeds; zero automatic containment; all CI/security checks green.

---

## H. Critical Blockers

1. **Windows PowerShell 5.1 Installer Bugs in Repo Source:** BOM-less UTF-8 em-dashes in `setup-wizard.ps1` et al. and `wevtutil` terminating error under `$ErrorActionPreference = "Stop"` block fresh sensor installation on Windows 10 until fixed and re-zipped.
2. **P2 Human Gate Unsatisfied:** Zero real Windows events exist in `soc_prime.db`; no real Windows XML / Sysmon / PowerShell 4104 / `EventRecordID` behavior has been observed or captured yet.
3. **Host Services & VM Stopped:** `vboxnet0` is `DOWN`, `windows10` VM is `saved`, and Kali listeners (`8000`, `8001`, `5173`) are stopped.
4. **Git Tracking Gap (`ui/src/lib/`):** Untracked frontend library files will break CI or any fresh checkout.
5. **Control-Plane API Lacks Session Auth:** `api/main.py` endpoints are currently unauthenticated on `127.0.0.1:8000` (acceptable temporarily on localhost during P2/P3 dev, must be closed per Spec §8 before P9).

---

## I. Recommended Next Phase / Task

**Select ONE next action: Complete P2 Real-VM Integration (`TASK-01` → `TASK-02`), NOT P4.**

**Justification:**
- P4 (Detection Engine) requires real captured Windows XML fixtures (Security `4688`/`4625`, PowerShell `4104` multi-fragment XML, Sysmon `1`/`17`–`21`, truncation limits) to validate field canonicalization and rule matching against genuine telemetry rather than synthetic assumptions.
- Currently, P2 has **never delivered a single real event** to Kali, and the repository's Windows sensor installer contains confirmed PowerShell 5.1 defects (`setup-wizard.ps1` BOM/em-dash parse error and `common.ps1` `wevtutil` terminating error) that will block installation on the VM.
- Fixing those sensor installer bugs (`TASK-01`), rebuilding `SOC-Prime-Windows-Sensor.zip`, bringing up the Kali + Windows 10 VM stack, and passing the P2 real-event acceptance gate (`TASK-02`) unblocks both P2 verification and trustworthy P4 development.

---

## J. Exact Operator Commands (For Current Configuration)

> Run **after** TASK-01 fixes the PowerShell 5.1 installer scripts and rebuilds `SOC-Prime-Windows-Sensor.zip` (or, if testing existing scripts interactively before TASK-01, note `setup-wizard.ps1` / `Get-ChannelSddl` may hit the PS 5.1 errors documented in §D.3).

### `[KALI LINUX]`
```bash
cd "/home/anonymous/Downloads/soc prime"

# 1. Ensure host-only adapter vboxnet0 is configured and start Windows 10 VM
VBoxManage hostonlyif ipconfig vboxnet0 --ip 192.168.56.1 --netmask 255.255.255.0
VBoxManage startvm "windows10" --type gui
ip -br addr show vboxnet0

# 2. Start Kali SOC Prime stack (Alembic + :8000 + :8001 + :5173)
./scripts/start_kali_monitor.sh
```
In a second Kali terminal (verify services & inspect collector token privately):
```bash
cd "/home/anonymous/Downloads/soc prime"
ss -lntp | grep -E ':8000|:8001|:5173'
curl -s http://127.0.0.1:8000/api/v1/health
curl -s http://192.168.56.1:8001/api/v1/health
grep '^SOC_PRIME_COLLECTOR_TOKEN=' .env | cut -d= -f2-
```
After Windows steps complete, verify real ingestion on Kali:
```bash
curl -s http://127.0.0.1:8000/api/v1/collectors | python3 -m json.tool
curl -s 'http://127.0.0.1:8000/api/v1/events?limit=5' | python3 -m json.tool
curl -sN --max-time 5 http://127.0.0.1:8000/api/v1/stream
xdg-open http://127.0.0.1:5173/monitoring
```

### `[WINDOWS 10 NORMAL POWERSHELL]`
```powershell
# Inspect current sensor state (if any) and verify network connectivity to Kali 192.168.56.1:8001
Get-NetIPConfiguration | Format-Table InterfaceAlias, IPv4Address, IPv4DefaultGateway -AutoSize
Test-NetConnection 192.168.56.1 -Port 8001
Invoke-RestMethod -Uri "http://192.168.56.1:8001/api/v1/health" -Method GET

Get-ScheduledTask -TaskName "SOCPrimeCollector" -ErrorAction SilentlyContinue | Select-Object TaskName, State
Test-Path "C:\ProgramData\SOCPrime\config\config.json"
Test-Path "C:\ProgramData\SOCPrime\config\collector.token.dpapi"
if (Test-Path "C:\ProgramData\SOCPrime\logs\status.json") { Get-Content "C:\ProgramData\SOCPrime\logs\status.json" -Raw }
if (Test-Path "C:\ProgramData\SOCPrime\logs\collector.log") { Get-Content "C:\ProgramData\SOCPrime\logs\collector.log" -Tail 30 }
```

### `[WINDOWS 10 ADMINISTRATOR POWERSHELL]`
```powershell
# Locate and extract SOC-Prime-Windows-Sensor.zip to $env:USERPROFILE\SOC-Prime-Windows-Sensor
$Zip = Get-ChildItem "$env:USERPROFILE\Downloads","$env:USERPROFILE\Desktop" -Filter "SOC-Prime-Windows-Sensor.zip" -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $Zip) { throw "SOC-Prime-Windows-Sensor.zip not found." }
Expand-Archive -LiteralPath $Zip.FullName -DestinationPath $env:USERPROFILE -Force
Set-Location (Join-Path $env:USERPROFILE "SOC-Prime-Windows-Sensor")

# Run installer & start background sensor under NT AUTHORITY\LOCAL SERVICE
.\INSTALL-AND-START.bat

# Verify status without starting a duplicate, then generate a harmless Security 4625 event
powershell -NoProfile -ExecutionPolicy Bypass -File ".\installer\status-sensor.ps1" -NoMenu

$p = ConvertTo-SecureString 'NotTheRealPassword_123!' -AsPlainText -Force
$c = New-Object System.Management.Automation.PSCredential ('.\socprime_nonexistent', $p)
try { $null = Start-Process cmd.exe -Credential $c -ErrorAction Stop } catch {}
Start-Sleep -Seconds 6

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5 | Select-Object TimeCreated, RecordId, Id, ProviderName
Get-WinEvent -LogName System -MaxEvents 5 | Select-Object TimeCreated, RecordId, Id, ProviderName
```

---

## K. Final Project Roadmap (Current State → P9 Done)

```text
[TASK-01: Fix PS 5.1 Installer BOM/Em-dash + wevtutil + StrictMode & Rebuild ZIP]
   │
   ▼
[TASK-02: P2 Real-VM Gate — Kali + Win10 VM Telemetry, Sanitized Fixtures, Equiv Tests]
   │
   ├──► [TASK-03: Git Hygiene (ui/src/lib/), CORS, Doc Reconciliation, UI Page Audit]
   │
   ▼
[TASK-04: P4 Detection Engine — Native Evaluator, WIN-001..WIN-008, 4104 Reassembly, Alerts API & UI]
   │
   ▼
[TASK-05: P5 Threat Case Engine — Entity Resolution, 4688<->Sysmon-1 Linking, Snapshots, Cases API & UI]
   │
   ├──────────────────────────────┐
   ▼                              ▼
[TASK-06: P6 AI Investigator]   [TASK-07: P7 Isolated Upload Pipeline (.evtx/.json/.csv)]
(Gemini+Ollama, Tools, Verifier)  │
   │                              │
   └──────────────┬───────────────┘
                  ▼
[TASK-08: P8 Evaluation Harness — 200+ Cases, Baseline Comparison, Metrics, Failure List]
                  │
                  ▼
[TASK-09: P9 Reports, Disabled Response Stub, UI Auth, Frontend Tests, Final README]
```
