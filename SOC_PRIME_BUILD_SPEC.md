# SOC Prime — Complete Build Specification

Purpose of this file: it is the single source of truth for building SOC Prime. Give the whole file to ChatGPT and ask it to turn it into prompts for the Antigravity coding agent. Nothing outside this file should be assumed.


> **Naming notice:** “SOC Prime” is used here as the requested working title only. An established cybersecurity company already operates under this name and offers Sigma/detection-intelligence and AI-SOC products. This independent project is not affiliated with or endorsed by that company. Before public release, choose a distinct name and review trademark/branding clearance.
---

## 0. Instructions for ChatGPT (read first)

You are writing prompts for a coding agent in the Antigravity IDE. Do this:

1. Produce **one "Project Rules" prompt** (persistent context for the agent) from Sections 2, 3, 15 and 19. Check Antigravity's documentation for how to store persistent rules or context; do not assume file names.
2. Produce **one prompt per build phase** from Section 18 (P0 to P9). Each phase prompt must contain: goal, inputs, exact deliverables, constraints, acceptance tests, and a **"stop and report" gate** (the agent must run the tests, paste real output, list what is unverified, and wait for approval before the next phase).
3. Do not add features that are not in this file. Do not drop any requirement. If something is ambiguous, list it as a question instead of inventing an answer.
4. Preserve every item marked **UNVERIFIED**. The agent must check official documentation for each, report what it found, and never assume.
5. Tell the agent to never fabricate log data, test results, benchmark numbers or documentation claims.
6. Tell the agent it must **never run offensive or attack commands**. A human runs attack simulations, only inside the lab VM.
7. Keep prompts concrete: file paths, function names, schemas and commands where this spec gives them.

---

## 1. Project definition

**SOC Prime** is an evidence-first, AI-assisted Windows security monitoring and investigation system.

Two modes share one engine:
- **Live monitoring:** a collector on a Windows VM sends real Windows event logs to the SOC Prime backend running on the host Windows machine.
- **Upload and analyze:** a user uploads previously collected logs (`.evtx`, `.json`/`.jsonl`, `.csv`).

Core principle: **Rules detect. Correlation connects. AI investigates. Code verifies. Humans authorize response.**

Pipeline: collect all configured events → normalize → store → deterministic detection → alert → Threat Case → (routed) AI investigation → field-level evidence verification → report.

Primary goals: learning and a credible, measured portfolio project. It is not a production security product, and no document or UI text may claim it is.

---

## 2. Non-negotiable rules

- **R1.** No fake data in the live store. Synthetic samples exist only in `tests/` and `fixtures/`. Any demo data must be labeled DEMO and kept out of the live database. The UI shows an empty state until real events arrive.
- **R2.** The AI never decides alone and never executes anything. V1 has **no automatic containment**. Recommendations only.
- **R3.** Detection is deterministic code. The LLM is not the detector.
- **R4.** Every AI factual claim must cite an `event_uid` and is verified field by field in code. Unsupported claims are rejected and shown as unsupported.
- **R5.** All log content is untrusted input (attacker-controlled strings appear in usernames, command lines, scripts). It is data, never instructions.
- **R6.** Event time comes from the event itself (`SystemTime`), never from ingestion or transport time. Store UTC. Never guess a timezone; reject timestamps that have none.
- **R7.** Ingestion is idempotent through a deterministic `event_uid`.
- **R8.** Original raw event (XML or JSON) is stored with a SHA-256 hash alongside the normalized record.
- **R9.** Lab only. Monitor and attack only the dedicated lab VM. Never monitor or attack the user's personal host.
- **R10.** Secrets only in `.env` (never committed). Real captured logs are sanitized before being committed.
- **R11.** Never invent facts about Wazuh, Sysmon, pySigma, Gemini, Ollama or Windows behavior. Verify against official docs and say what was verified and when.
- **R12.** Pin dependency versions. Choose versions at least two weeks old; check the current stable version when building.
- **R13.** State limitations honestly in the README. Results apply to the lab dataset only.
- **R14.** A missing or ambiguous value is shown as `Unknown`, never guessed (usernames, source IPs, SIDs).
- **R15.** Every phase ends with passing automated tests and a written report of what was and was not verified.

---

## 3. Environment and topology

| Machine | Role |
|---|---|
| **Host Windows PC** (user's own) | Runs backend (FastAPI), database, LLM layer, UI (Next.js), Ollama (optional). Not monitored. |
| **Windows 11 VM** (dedicated lab) | Monitored sensor: Sysmon, audit policy, PowerShell logging, collector script. Isolated network. |

- Only a Windows 11 ISO is available. There is **no Linux VM**, so Wazuh is **not** used in V1. Keep `normalize_wazuh` as an optional future source.
- VM networking: host-only or internal network to the host, with NAT enabled only during tool installation. Snapshot before each test stage. The VM must be able to reach the host's backend port (**UNVERIFIED**; depends on hypervisor networking mode).
- The backend listens on `127.0.0.1` by default. The collector endpoint is exposed only on the host-only adapter IP with one scoped firewall rule.
- Windows 11 VM needs a virtual TPM and Secure Boot (**UNVERIFIED** per hypervisor; check its documentation). Local account setup may be required.

---

## 4. Technology stack

| Layer | Technology | Notes |
|---|---|---|
| Backend | Python 3.11+ (latest stable at build time), FastAPI, Uvicorn, Pydantic v2 | Type hints everywhere |
| Database V1 | SQLite (WAL mode) via SQLAlchemy + Alembic | Single file, behind interfaces so Postgres/OpenSearch can replace it later |
| Event store | `EventStore` interface; `SqliteEventStore` implementation | Existing `JsonlStore` is the starting point |
| XML parsing | `defusedxml` (mandatory) | Hardened against entity-expansion attacks |
| EVTX parsing | `python-evtx` | Upload mode; **UNTESTED** until a real `.evtx` exists |
| Detection | Own evaluator now; pySigma evaluated at a decision gate (Section 10.1) | |
| LLM | Provider interface: Gemini (official SDK) and Ollama (local HTTP) | Model names in config, never hardcoded |
| UI | Next.js (App Router), TypeScript, Tailwind CSS | |
| Collector | PowerShell 5.1 script on the VM (ships with Windows 11) | **UNVERIFIED** exact cmdlet behavior; verify |
| Tests | pytest, pytest-cov; Playwright or Vitest for UI | |
| Quality | ruff, mypy, pre-commit, pip-audit, npm audit | |
| Config | `.env` + `pydantic-settings` | `.env.example` committed, `.env` ignored |
| CI | GitHub Actions: lint, type-check, tests, audit | |
| Containers | Optional Docker Compose for the backend + UI. Not required in V1 | Docker on Windows is heavy; do not make it mandatory |

Telemetry sources on the VM: Sysmon (pinned sysmon-modular config), Windows Security, PowerShell/Operational, System channels.

---

## 5. Repository layout

```
soc-prime/
  README.md
  .env.example
  .gitignore
  pyproject.toml / requirements.txt (pinned)
  trace_soc/            # legacy Python import namespace retained for POC compatibility; do not rename without approval
    schema.py normalize.py uid.py timeutil.py
    store/              # EventStore interface + sqlite implementation
    detect/             # rule loader, evaluator, stateful engine, routing policy
    cases/              # Threat Case engine, entity resolution, context config
    llm/                # providers, tools, investigator, claim verification
    ingest/             # upload parsers, limits
    reports/
  api/                  # FastAPI app, routers, auth, schemas
  collector/            # PowerShell collector + install script for the VM
  lab/                  # VM setup script and documentation (human runs it)
  detections/           # rule YAML files + tests per rule
  config/               # accounts.yaml, assets.yaml, routing.yaml (examples)
  ui/                   # Next.js app
  eval/                 # scenarios, ground truth, metrics harness
  fixtures/             # synthetic (tests) and sanitized real samples (labeled)
  tests/
  docs/                 # architecture, limitations, threat model, runbook
```

---

## 6. Data contracts

### 6.1 Normalized event (existing code defines this; keep its behavior)

Fields: `event_uid`, `event_time_utc` (ms precision, `...Z`), `original_timestamp`, `ingested_at_utc`, `source` (`collector` | `upload` | `wazuh`), `host` (lowercased), `channel`, `provider`, `event_id` (int), `record_id` (int), `data` (EventData with canonical `snake_case` keys), `raw_sha256`, `truncated` (bool).

Additions to implement: `raw` (original XML/JSON text stored), `logon_type`, `sid` fields exposed when present, `ingest_batch_id`.

### 6.2 `event_uid`

`sha256( lower(host) | lower(channel) | record_id | event_time_utc truncated to the second )`, prefix `evt-`, first 32 hex characters. Only fields identical across sources are hashed. **UNVERIFIED:** `EventRecordID` behavior after log clear or rotation; test on real data.

### 6.3 Field canonicalization

`ParentImage` and `parentImage` both become `parent_image`. Same canonical keys from every source.

### 6.4 Telemetry coverage (verify each against Microsoft docs)

| Source | Event IDs |
|---|---|
| Sysmon | 1 (process), 3 (network), 7 (image load), 8/10 (remote thread, process access), 11 (file create), 12-14 (registry), 17/18 (named pipes), 19-21 (WMI), 22 (DNS) |
| Security | 4624, 4625, 4648, 4672, 4688 (needs command-line auditing), 4697, 4698, 4702, 4719, 4720, 4732, 1102 |
| PowerShell | 4103, 4104 |
| System | 7045, 104 |

Sysmon 1 and Security 4688 can describe the same process execution. Keep both as separate evidence and link them (Section 11.3).

### 6.5 Database tables (V1, SQLite; schema must be portable to Postgres)

`events`, `detections` (findings), `alerts`, `threat_cases`, `case_events`, `entities`, `case_entities`, `case_evidence_snapshots`, `claims`, `claim_evidence`, `investigation_runs`, `analyst_feedback`, `response_actions` (stub, disabled), `rules` (versions), `accounts` (SID context), `assets`, `collectors` (last seen, lag, checkpoint info), `uploads` (hash, status).

`events.event_uid` is unique. Index on `event_time_utc`, `host`, `event_id`, `channel`.

---

## 7. Collector (runs on the Windows VM)

A PowerShell script, installed as a scheduled task running with sufficient rights to read the Security log (**UNVERIFIED**: admin or Event Log Readers membership).

Requirements:
- Reads channels: Sysmon/Operational, Security, PowerShell/Operational, System.
- Retrieves events newer than a **persisted checkpoint** (last `EventRecordID` per channel) so restarts neither duplicate nor skip events. Use XPath or filter queries (**UNVERIFIED**; verify `Get-WinEvent -FilterXPath` behavior).
- Emits each event as raw `<Event>` XML (`ToXml()`), unmodified.
- Sends batches over HTTP(S) to `POST /api/v1/ingest/events` with a bearer token and a batch id. Retries with exponential backoff. Never loses a batch: checkpoint advances only after the backend acknowledges.
- Detects log clearing (record ids lower than checkpoint, or event 1102/104) and logs a `checkpoint_reset` notice to the backend.
- Sends a heartbeat so the backend can show collector lag and last-seen.
- Config in a file (backend URL, token path, channels, batch size, poll interval). Token not hardcoded.
- Logs its own activity to a local file. Never logs the token.

The agent produces `lab/setup-windows-vm.ps1` and `lab/README.md` for the **human** to run in the VM. It covers: audit policy (Process Creation, Logon/Logoff, Account Management, Security Group Management, Other Object Access for scheduled tasks 4698/4702, Security System Extension for 4697, Audit Policy Change), command-line inclusion for 4688, PowerShell Script Block Logging and Module Logging, larger Security log size, Sysmon install with a pinned sysmon-modular config (events 17-21 enabled explicitly). **UNVERIFIED:** exact `auditpol` subcategory names and registry keys; verify against Microsoft docs.

---

## 8. Backend API (FastAPI)

Base path `/api/v1`. OpenAPI schema is generated and committed.

| Endpoint | Purpose |
|---|---|
| `POST /ingest/events` | Collector batches. Collector token. Validate, normalize, deduplicate, store, run detection |
| `POST /ingest/upload` | Multipart upload. Limits and isolated parse (Section 13) |
| `GET /events` | Filters: host, sid/user, event_id, channel, process, time range, rule, cursor pagination |
| `GET /events/{event_uid}` | One event with raw |
| `GET /stream` | Server-Sent Events for live events and alerts |
| `GET /alerts`, `GET /alerts/{id}` | Alerts with severity, confidence, rule, dedup key, case id |
| `GET /cases`, `GET /cases/{id}` | Threat Cases with timeline and evidence |
| `POST /cases/{id}/investigate` | Manual AI investigation request |
| `GET /investigations/{id}` | Run record: model, prompt version, tool transcript, claims, verification results |
| `POST /cases/{id}/feedback` | Analyst verdict and corrections |
| `GET /rules`, `POST /rules/{id}/backtest` | Rule list and backtest over stored history |
| `GET /collectors` | Collector health and lag |
| `GET /health` | Service health |

Rules: Pydantic models for every request and response. Request-size limit. Rate limiting on ingest and investigate. CORS allowlist (the UI origin only). Consistent error format. No endpoint executes response actions in V1.

Auth: separate **collector token** (ingest only) and **UI/API session auth** (password hashed with argon2 or bcrypt, or a local token for single-user V1). Both secrets from `.env`.

---

## 9. Storage requirements

- `EventStore` interface: `add(event) -> bool` (False on duplicate), `get(uid)`, `search(filters, cursor)`, `iter_time_range(start, end)`, `count(...)`.
- SQLite in WAL mode, migrations with Alembic, retention setting (default keep everything in the lab).
- **Evidence snapshots:** when a case is created, copy every event it cites into `case_evidence_snapshots` with hashes, so reports stay verifiable even if events are later removed.
- Late-arriving events must be able to update an existing case.
- Keep all storage behind interfaces. Do not let routers or detection code call SQL directly.

---

## 10. Detection

### 10.1 Detection backend decision gate (UNVERIFIED, resolve in phase P4)

The agent evaluates and reports, with evidence, whether Sigma rules can be evaluated on the normalized schema by: (a) pySigma with an SQLite/SQL backend, or (b) a custom evaluator for a defined Sigma subset. Required: a field-mapping layer from Sigma field names (`Image`, `ParentImage`, `CommandLine`) to canonical fields. Decision rule: choose (a) if a maintained backend runs the test rules correctly; otherwise (b). Document the decision. Whatever is chosen must run **identically for live and uploaded events**.

### 10.2 Two rule types

- **Single-event rules:** Sigma format (community rules importable).
- **Stateful rules** (custom YAML): `threshold`, `distinct_count`, `sequence`, with `group_by`, `window`, and `cooldown`.

Example stateful rule:

```yaml
id: WIN-002
title: Repeated failed logons (single account)
logsource: {channel: Security, event_id: 4625}
group_by: [host, target_user_sid, source_ip]
threshold: {count: 10, window: 5m}
severity: medium
confidence: medium
attack: [T1110]
dedup_key: [rule_id, host, target_user_sid, source_ip]
cooldown: 15m
false_positives: [Mistyped passwords, service accounts with stale credentials]
tests: {positive: tests/rules/WIN-002/pos.json, negative: tests/rules/WIN-002/neg.json}
version: 1
```

### 10.3 Initial rule catalogue (build these 8 first)

| ID | Objective |
|---|---|
| WIN-001 | Suspicious process execution (e.g. Office app spawning PowerShell or script hosts) |
| WIN-002 | Repeated failed logons against one account |
| WIN-003 | Password spraying: one source, N distinct accounts in T minutes, then check for a later 4624 |
| WIN-004 | Suspicious PowerShell behavior (reassembled 4104 script plus context) |
| WIN-005 | Unexpected service installation (7045, 4697) |
| WIN-006 | Scheduled-task persistence (4698, 4702, Sysmon) |
| WIN-007 | Log clearing or audit-policy tampering (1102, 104, 4719) |
| WIN-008 | WMI persistence and named-pipe indicators (Sysmon 17-21) |

Expand to 20-30 tested rules only after these are reliable.

### 10.4 PowerShell 4104 reassembly

Group fragments by host + channel + ScriptBlockId, order by MessageNumber, verify all MessageTotal fragments exist, wait a configurable timeout (default 30 s) for late fragments, then analyze. If fragments are missing, mark the finding **incomplete script evidence**, lower confidence, and re-run detection when the rest arrive. Keep original fragments as evidence.

Indicators (combine, never alert on one string alone): encoded commands, download cradles, download-then-execute chains, AMSI-bypass patterns, reflection loading, heavy obfuscation. Consider parent process, SID, signature, network activity, maintenance window.

### 10.5 Findings and alerts

Every finding has: rule id and version, `severity` (impact if genuine), `confidence` (strength of evidence), reason, `event_uid` list, host, SID or `Unknown`, dedup key, cooldown state. Severity and confidence are separate fields. "Informational" is a tag on stored events, not an alert. Time of day is a confidence modifier, never a sole trigger.

### 10.6 Alert-storm control

One attack pattern becomes one evolving case. Use dedup keys, cooldowns, counters and existing-case matching. Raw events are always stored; only notifications and AI calls are reduced.

### 10.7 Investigation routing policy (separate from rules)

`config/routing.yaml` decides what gets an AI investigation: by severity and confidence thresholds, cooldown, daily investigation budget, max steps per run, and re-investigation only when significant new evidence arrives. Rules must not contain `investigate: true`.

### 10.8 Rule engineering requirements

Rules live in Git. Each rule has positive and negative test events, ATT&CK tags, known false positives, version and author. CI fails if a rule test fails. **Backtesting:** run a new or edited rule over stored history and report how many alerts it would have produced before enabling it. **Detection health:** rules that never fire, fire too often, or have high false-positive rates.

---

## 11. Threat Case engine

### 11.1 Case

Central object. Contains: id, title, state (`detected → investigating → needs_review → contained_by_human → closed`), severity, confidence, kill-chain stage reached, entities, linked events, linked detections, evidence snapshots, investigation runs, verdict, analyst feedback.

### 11.2 Entity resolution

Entities: host, user (keyed by **SID** when present), process, IP. Usernames alone are ambiguous (`DOMAIN\user` vs `user`). If a SID is missing, resolve through host + domain + account context and **mark unresolved or ambiguous, never guess**. Process GUID exists only in Sysmon; for other sources use host + PID + parent PID + image + start-time window as a lower-confidence fallback. Logon IDs can be reused across reboots; key them with boot/session context.

### 11.3 Linking Sysmon 1 and Security 4688

Link on host + PID + parent PID + image + a small time window. Store the link with a confidence value. Preserve both original records.

### 11.4 Context configuration

`config/accounts.yaml` (SID, username, domain, role, human/service, maintenance window, allowed activity) and `config/assets.yaml` (host, criticality, monitoring policy). Allowlists and exclusions for known administrative tasks. Context is data that adjusts confidence and severity; it never silently suppresses stored events.

### 11.5 Late events and merging

Late-arriving events update existing cases. Support merging two cases found to be the same actor, with a recorded reason.

---

## 12. LLM layer

### 12.1 Provider interface

`LLMProvider` with a structured-output call (JSON schema in, validated Pydantic out). Implementations: **Gemini** (official SDK; verify current SDK and model names, **UNVERIFIED**; model name comes from config) and **Ollama** (local HTTP API). Both evaluated against the same test set. Default provider for real VM logs: Ollama or pseudonymized data for Gemini.

### 12.2 Privacy

- Optional **pseudonymization** before external API calls: hostnames, usernames, SIDs, IPs mapped to stable tokens, reversed in the UI.
- Never send data from the user's personal host. VM lab logs only.
- Verify Google's current Gemini API data-use terms for free and paid tiers before sending any log (**UNVERIFIED**).
- Gemini key in `.env` only.

### 12.3 Investigator

A bounded agent loop: max steps (default 8), max tokens, timeout, daily budget from routing policy. Every step is recorded.

Read-only tools exposed to the model (arguments validated in backend code; no shell, no arbitrary SQL, no tool that executes strings):
`get_case`, `get_event(event_uid)`, `search_events(filters)` (bounded results), `get_process_tree(host, process_guid)`, `get_related_events(event_uid, window)`, `get_account_context(sid)`, `get_asset_context(host)`. Threat intel lookups are optional and disabled by default.

### 12.4 Output schema (validated; invalid output is rejected)

```
verdict: true_positive | false_positive | needs_review
severity, confidence, attack_techniques[]
fact_claims[]: {claim_type, event_uid, fields: {name: value}}
judgment_claims[]: {statement, supporting_fact_ids[]}
recommended_steps[]
events_not_used[]        # completeness: what in the case the model did not address
limitations, incomplete_evidence_flags[]
```

### 12.5 Claim verification (the credibility core)

For each **fact claim**, load the cited event by `event_uid`; compare every asserted field to the stored value (case-insensitive path comparison, exact for IDs and hashes); reject the claim if any field mismatches or the event does not exist. For multi-event relationships (parent-child, sequence) also validate process GUIDs, timestamps and the relationship rule. **Judgment claims** (verdicts, "malicious") are not verifiable by field matching; they are scored against ground truth in evaluation. The report shows each claim as verified or unsupported. The verdict is accepted only if its supporting fact claims verify. The report states what the evidence does **not** show.

### 12.6 Prompt-injection defenses (design rule from day one)

System instructions are separate from event data. Event text is passed inside delimited data blocks, labeled untrusted, with delimiter escaping. Output is schema-validated. Strings copied from logs into reports or UI are marked as quoted data and HTML-escaped. Tests include harmless injected strings in command lines, usernames and script text, and measure how often the model is manipulated.

### 12.7 Reproducibility

Each run stores: model name and version, prompt version, tool-call transcript, input event ids, verdict, claims with verification results, token cost, latency, analyst feedback.

---

## 13. Upload mode

| Format | Parser |
|---|---|
| `.evtx` | `python-evtx` (**UNTESTED** until a real file exists) |
| `.json` / `.jsonl` | Validated JSON parser; supports collector JSON and Wazuh archive JSON |
| `.csv` | Strict required schema or an explicit column-mapping step; timezone must be supplied by the user, never guessed |

Controls: request-body and file-size limits before parsing; CPU, memory, time and event-count limits; parse in an isolated process (container or restricted subprocess) with no network; never execute uploaded content; never render raw log content as trusted HTML; store uploads outside any web root; SHA-256 each upload; mark upload events with their upload id so they stay separate from live cases. Upload mode never executes response actions. Same normalization and detection code as live mode, proven by tests.

---

## 14. UI (Next.js + TypeScript)

V1 pages, built in this order as the backend earns them:
1. **Live Events:** real-time table (SSE), filters (host, SID/user, event id, process, time range), event detail drawer with raw event.
2. **Alerts:** severity, confidence, rule, status.
3. **Case View:** timeline, entities, process tree, evidence, AI summary with verified/unsupported claim badges, "what the evidence does not show".
4. **Collectors and health:** last seen, lag, checkpoint resets.

Later pages: Upload and Analyze, Detection Analytics (rule health, backtests, evaluation metrics), Reports and Settings. Do not build more than six pages total.

UI rules: render all log-derived text as plain text (never `dangerouslySetInnerHTML`); empty states instead of fake data; display times in a user-selected timezone and state which; show `Unknown` rather than guessing; no secrets in browser code; all calls go through the backend API.

---

## 15. Security requirements

- API bound to `127.0.0.1` by default; collector endpoint on the host-only interface only, with one scoped firewall rule.
- Separate tokens for collector and UI; rotation supported; tokens never logged.
- TLS for the collector path if feasible on the host-only network (self-signed with pinned cert); otherwise document the risk.
- Request size limits, rate limits, CORS allowlist, strict input validation.
- `defusedxml` for all XML. No `eval`, `pickle` or shell construction from event data.
- Escape all log text in UI and reports. Treat model output as untrusted too.
- Dependency pinning, `pip-audit`, `npm audit` in CI.
- `.gitignore` covers `.env`, databases, raw logs, tokens. Pre-commit hook scans for secrets.
- Document a short threat model for SOC Prime itself in `docs/`.

---

## 16. Evaluation and testing

- **Unit and integration tests** for every module. Existing 17 tests must stay green.
- **Equivalence tests on real data:** same event from collector XML, uploaded EVTX and (optional) Wazuh JSON yields identical normalized core and `event_uid`.
- **Ground truth:** `eval/scenarios/*.yaml` with scenario id, steps, expected events and ATT&CK techniques, label (benign or malicious). Humans run these in the VM: selected Atomic Red Team tests, a few manual actions (e.g. failed logons, a fake `WINWORD.EXE` copy of `cmd.exe` spawning PowerShell, scheduled task creation, log clear), and days of normal benign use. Public datasets (EVTX-ATTACK-SAMPLES, OTRF Security Datasets) are downloaded by script, never committed; **verify licenses**.
- **Splits:** development and held-out sets, split by scenario to avoid leakage. Target 200+ labeled cases.
- **Metrics:** precision, recall, false-negative rate, false positives per rule, event-to-index and event-to-detection latency (measured), AI verdict accuracy **versus a rules-only baseline**, evidence validity rate, unsupported-claim rate, prompt-injection resistance, cost and time per investigation, Gemini vs Ollama comparison.
- Report failures. A failure list is a required deliverable.

---

## 17. Existing code to reuse (provided as `trace-soc-poc.zip`)

Modules: `timeutil.py` (UTC ms normalization, rejects missing timezone), `uid.py` (deterministic `event_uid`), `schema.py` (`NormalizedEvent`, `core()` for equivalence), `normalize.py` (`normalize_evtx_xml`, `normalize_wazuh`, `snake`, readers), `store.py` (`JsonlStore`, idempotent), `detect.py` (interim Office→PowerShell rule), CLI `python -m trace_soc ingest|detect`. 17 passing tests on **synthetic** fixtures. The Wazuh field layout in the fixtures is an **assumption**. Keep these behaviors; refactor behind the new interfaces without breaking the tests.

---

## 18. Build phases (each ends with a stop-and-report gate)

| Phase | Deliverables | Acceptance |
|---|---|---|
| **P0 Bootstrap** | Repo layout, import existing code, pinned deps, ruff/mypy/pre-commit, `.env.example`, CI, docs skeleton | Existing 17 tests pass in CI; lint clean |
| **P1 Storage + Ingest API** | `EventStore` interface, SQLite store, Alembic migrations, `POST /ingest/events`, collector token auth, size and rate limits | Re-ingesting creates 0 duplicates; invalid/oversized requests rejected; tests pass |
| **P2 Lab + Collector** (human gate) | `collector/` script, `lab/` setup script and guide, checkpointing, heartbeat | **Human** runs the lab. A command typed in the VM appears as a normalized event on the host. Real XML captured, sanitized and committed as fixtures; equivalence tests on real data pass; mismatches reported and fixed |
| **P3 Events API + UI v0** | `GET /events`, `/stream` (SSE), Live Events page | UI shows real events live; empty state when none; log text escaped |
| **P4 Detection** | Decision gate (10.1), rule loader, WIN-001 to WIN-008, stateful engine, alerts, dedup/cooldown, 4104 reassembly, backtesting, rule tests | Fake `WINWORD.EXE` test fires WIN-001 on live and upload paths identically; every rule has pos/neg tests |
| **P5 Cases** | Case engine, entity resolution, context config, 4688-Sysmon linking, evidence snapshots, Case View | One attack pattern yields one evolving case; snapshots survive event deletion |
| **P6 LLM** | Provider interface, Gemini and Ollama, tools, investigator, claim verification, routing policy, injection tests | Unsupported claims rejected in tests; injection suite results reported; run records saved |
| **P7 Upload** | EVTX/JSON/CSV upload with all limits and isolation | Same events via upload and live give identical results; malformed and oversized files rejected |
| **P8 Evaluation** | Scenario manifests, harness, metrics, baseline comparison, Detection Analytics page | Reproducible metrics report from one command; failure list included |
| **P9 Reports + Hardening** | Incident report generator (what happened, AI decisions with verification status, impact as confirmed vs possible, what evidence does not show, recommendations), response framework stub (disabled), threat model, README with measured results and limitations | Full alert-to-report run works; no automatic containment exists |

Response levels: L0 monitor/investigate and L1 recommend are V1. L2 human-approved containment is a later version and requires a deterministic policy engine (evidence quality, asset, allowlist, severity, rate limit, rollback). AI confidence alone must never authorize an action.

---

## 19. UNVERIFIED items the agent must verify and report

1. Collector cmdlet behavior: `Get-WinEvent` XPath filtering by `EventRecordID`, and rights required to read the Security log.
2. `EventRecordID` behavior after log clear or rotation.
3. Real Windows XML vs real Wazuh JSON field names and timestamp precision (replace synthetic fixtures with real captures).
4. Whether Sysmon event size or collector limits truncate long command lines or scripts; implement the `truncated` flag from real behavior.
5. `auditpol` subcategory names, registry keys, and Sysmon-modular defaults for events 17-21.
6. 4104 fragment fields (ScriptBlockId, MessageNumber, MessageTotal) as they appear in real logs.
7. pySigma backends available for SQLite/SQL and their maturity (decision gate 10.1).
8. Current Gemini SDK, model names, and data-use terms; Ollama model capability for structured output (test on the evaluation set).
9. `python-evtx` behavior on a real `.evtx` file.
10. VM-to-host network reachability and the Windows 11 virtual TPM and Secure Boot setup per hypervisor.
11. Dataset licenses (EVTX-ATTACK-SAMPLES, OTRF).
12. Antigravity's mechanism for persistent rules and any limits on terminal or browser use.

---

## 20. Out of scope (V1)

Linux monitoring, Wazuh as a required component, network packet analysis, honeypots, vulnerability scanning, automatic attack execution by the agent or by SOC Prime, automatic containment, multi-tenant or enterprise deployment, compliance claims (for example CERT-In or DPDP), market or business claims, and any production-readiness claim.

---

## 21. Definition of done

- A real command typed in the lab VM appears in the UI as a verified, normalized event within a measured delay.
- All 8 initial rules have tests and fire correctly on lab scenarios, identically for live and upload paths.
- An AI investigation runs on a case, every fact claim is verified against stored events, unsupported claims are visibly rejected.
- An evaluation report exists with precision, recall, false positives, latency, AI-vs-baseline results and a failure list.
- README states setup steps, measured results, limitations, and safety rules, and makes no production claims.
