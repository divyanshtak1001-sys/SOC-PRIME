# SOC Prime — Initial State Audit (Stage 0)

> Generated: 2026-12-03 · Host: Kali Linux (x64) · Repo: `/home/anonymous/Downloads/soc prime`
> Read-only audit. No application code was modified by this audit (only a `.gitignore` bug fix, see §5).

## 1. Repository

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD commit | `f6ff44b feat(sensor,live): match ZIP deployment spec, add Events/SSE API and wire live monitoring UI` |
| Prior commit present | `3844014 feat(sensor): add least-privilege one-click Windows sensor ZIP and resource telemetry` — YES |
| Commits before those | `8681ebf` (P2 raw-xml/quarantine/normalizer), `12dd597` (P1 EventStore/schema/ingest), `4d5b6e9` (P0 bootstrap) |
| Uncommitted diff (tracked) | none (`git diff --stat` empty) |
| Untracked | `MediaCreationTool.exe` (22 MB Windows ISO helper — **should not** be committed), and `ui/src/lib/` (see §5) |
| Tracked files | 135 |

Latest two reported commits **are present**, and Git history matches the reported phase progression.

## 2. Source layout (actual)

- Backend: `api/` (FastAPI): `main.py`, `collector_app.py`, `config.py`, `dependencies.py`, `routers/{health,ingest,events,collectors}.py`
- Core: `trace_soc/`: `schema.py`, `normalize.py`, `uid.py`, `timeutil.py`, `store/{base,sqlite,models,migrations}.py`
- Phase packages **empty (stubs, 1 line each)**: `trace_soc/detect/`, `trace_soc/cases/`, `trace_soc/llm/`, `trace_soc/ingest/`, `trace_soc/reports/`
- `detections/` contains only `.gitkeep` → **all 8 rules are unimplemented**
- Frontend: `ui/` Vite + React 19 + TS (11 pages in `App.tsx`)
- Collector: `collector/windows_collector.ps1` (896 lines, complete), `packaging/windows-sensor/` (one-click ZIP source)
- Migrations: 3 Alembic revisions (events table, quarantine+collectors tables, resource_usage json)
- Database: `soc_prime.db` exists (WAL: `.db-wal` present)

## 3. Baseline test / lint / type results

| Check | Command | Result |
|---|---|---|
| Pytest | `python -m pytest -q` | **60 passed**, 0 failed, 0 skipped |
| Ruff | `ruff check trace_soc api tests scripts` | **All checks passed** |
| Mypy (strict) | `mypy trace_soc api` | **Success: no issues found in 25 source files** |
| Python | `.venv` → 3.14.10 | deps installed |
| Node / npm | v24.22.2 / 12.2.1 | `ui/node_modules` present |

Only warning: `StarletteDeprecationWarning` about `httpx`/TestClient (cosmetic).

## 4. Machine environment (Kali host)

| Interface | Address | Notes |
|---|---|---|
| `lo` | 127.0.0.1 | |
| `wlan0` | 192.168.31.71/24 | home LAN (default route) |
| `vboxnet0` | **192.168.56.1/24** | **UP** — VirtualBox host-only adapter |
| `vboxnet1` | — | DOWN (unused) |
| `docker0` | 172.17.0.1 | DOWN |

- VirtualBox host-only if `vboxnet0`: IPAddress `192.168.56.1`, mask `255.255.255.0`, Status **Up**, DHCP disabled.
- Running VM: **`windows10`** (`{8f06003a-…}`, guest type `Windows10_64`, 4398 MB).
- VM NICs: **nic1 = NAT**, **nic2 = hostonly** (adapter 2 on vboxnet0).
- Listener ports 8000 / 8001 / 5173: **currently free** (nothing running).
- Backend deps installed in `.venv`. Frontend deps installed in `ui/node_modules`.

## 5. Missing UI source files — root cause found & fixed

Files `ui/src/lib/{api,types,hooks,format}.ts` exist on disk but were **untracked** because
`.gitignore` line 25 had a bare `lib/` rule (meant for Python `build/lib/`) that matches *any*
directory named `lib`, including `ui/src/lib/`.

**Fix applied:** anchored the rule to `/lib/` (repo root only) with an explanatory comment.
Confirmed: `git check-ignore ui/src/lib/api.ts` now returns nothing; `git status` shows `?? ui/src/lib/`.
The four files are legitimate hand-written source (no secrets, no build output) and are safe to track.

## 6. Configuration found (`.env`, secrets not printed)

| Key | Value |
|---|---|
| `SOC_PRIME_HOST` | 127.0.0.1 |
| `SOC_PRIME_PORT` | 8000 |
| `SOC_PRIME_COLLECTOR_HOST` | **192.168.56.1** |
| `SOC_PRIME_COLLECTOR_PORT` | 8001 |
| `SOC_PRIME_DATABASE_URL` | sqlite:///./soc_prime.db |
| `SOC_PRIME_CORS_ORIGINS` | `["http://localhost:3000"]` ← **mismatch**, UI runs on :5173 (will fix in Kali config stage) |
| `SOC_PRIME_LLM_PROVIDER` | ollama |
| SECRET_KEY / COLLECTOR_TOKEN | present (64 chars each); Gemini key empty |

## 7. P0–P3 assessment

| Phase | Assessed state | Basis |
|---|---|---|
| P0 Bootstrap | **VERIFIED** | tests+lint+mypy green, CI workflow present |
| P1 Storage + Ingest | **VERIFIED** | store/ingest tests pass; migrations present |
| P2 Lab + Collector | **IMPLEMENTED, NOT VERIFIED** | collector code complete; **no real VM event evidence yet** |
| P3 Events API + SSE/UI | **VERIFIED (code)** | events API + SSE tests pass; UI Live Monitoring wired |

## 8. Critical VM networking finding (pre-Stage-1)

- The VM IP provided (`10.0.2.15`) is the **VirtualBox NAT** address of the guest; the Kali host
  **cannot route to it** (ping to 10.0.2.15 = 100% loss). NAT is guest→outbound only.
- The Kali↔VM integration **must** use the host-only adapter (`vboxnet0`, 192.168.56.1/24).
- ARP + ping probe of the host-only subnet found a live guest at **192.168.56.100** (`REACHABLE`,
  3/3 replies, MAC redacted, VirtualBox OUI). Host-side TCP ports 3389/445/etc. are
  currently closed/filtered from Kali (expected: Windows Firewall blocks inbound by default).
- Conclusion: use `192.168.56.100` as `WINDOWS_VM_IP` for host-only traffic; `10.0.2.15` stays as
  NAT and must **not** be used in `backend_url`.

## 9. Outstanding problems

1. P2 real-VM telemetry unproven (needs Windows-side collector run — human gate).
2. `trace_soc/detect`, `cases`, `llm`, `ingest`, `reports` are empty stubs (P4–P9).
3. CORS origin mismatch (`3000` vs `5173`).
4. `MediaCreationTool.exe` untracked at repo root (keep out of Git).
5. No `scripts/start-soc-prime.sh` / `stop` / `status` yet (only `start_kali_monitor.sh`).

## 10. Environment values record

```
KALI_HOST_ONLY_IP=192.168.56.1
WINDOWS_VM_IP=192.168.56.101      # host-only NIC 'Ethernet 2', MAC redacted (= VBox nic2) — AUTHORITATIVE
WINDOWS_NAT_IP=10.0.2.15          # NAT only, not routable from Kali
STRAY_HOST_ON_SUBNET=192.168.56.100   # responds to ping but is NOT the VM; ignore
SUBNET=192.168.56.0/24
BACKEND_PORT=8000    (control plane, 127.0.0.1)
COLLECTOR_PORT=8001  (VM-facing, 192.168.56.1)
FRONTEND_PORT=5173
```

---

## 11. Stage 0 re-audit — 2026-12-03 (live re-verification)

The environment at the start of this build session differed from the earlier snapshot:
the VM was **powered off** and `vboxnet0` was **Down**. Actions taken (Kali side):

| Action | Command | Result |
|---|---|---|
| VM was off | `VBoxManage list runningvms` | empty |
| Set host-only IP | `VBoxManage hostonlyif ipconfig vboxnet0 --ip 192.168.56.1 --netmask 255.255.255.0` | ok |
| Start VM headless | `VBoxManage startvm windows10 --type headless` | started; `vboxnet0` came up automatically (UP, 192.168.56.1/24) |
| Guest reachable | `ping -c2 192.168.56.100` | 2/2 replies, ARP REACHABLE (MAC redacted) |
| Second ARP entry | `192.168.56.101` | ARP REACHABLE but **0/2 ping** — not the collector target; ignore |
| Backend stack | `nohup ./scripts/start_kali_monitor.sh` | control 127.0.0.1:8000, collector 192.168.56.1:8001, UI 127.0.0.1:5173 — all LISTEN |
| Health | `curl 127.0.0.1:8000/api/v1/health` and `curl 192.168.56.1:8001/api/v1/health` | `{"status":"ok","database":"connected","wal_mode":true}` |
| Unauthenticated ingest | `POST :8001/api/v1/ingest/raw-xml` no token | **401** (correct) |
| Tests | `.venv/bin/python -m pytest -q` | **60 passed** |
| Sensor ZIP | `sha256sum SOC-Prime-Windows-Sensor.zip` | `6d8b7dfc…f5223e` — matches `.sha256` file; 22 files, config default `http://192.168.56.1:8001` |

**Database state:** `events` table = **0 rows**. Only a `kali-selftest` collector heartbeat exists
(status `offline`, last seen 2026-12-03T12:00:54Z). **No real Windows telemetry has ever been
ingested.** P2 therefore remains **IMPLEMENTED, NOT VERIFIED** until the Windows-side gate in
`docs/evidence/P2-REAL-VM-VALIDATION.md` §C is completed by a human operating the VM.

**Pending human gate (Windows VM):** install + start the sensor, generate a harmless Security 4625,
and paste back the two Kali `curl` outputs. Detection (P4) remains NOT IMPLEMENTED (`trace_soc/detect`
is a one-line stub; `detections/` holds only `.gitkeep`).
