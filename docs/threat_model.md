# SOC Prime — Threat Model

## Threat Matrix

| Asset | Threat | Vector | Mitigation in SOC Prime |
|---|---|---|---|
| **Host System** | Compromise via malicious log content | Crafted EVTX, XML, or command strings containing exploits | `defusedxml` parses all XML; no `eval`, `pickle`, or shell execution from event data; isolated upload process. |
| **API Endpoints** | Denial of Service / Resource Exhaustion | Flooding ingest or upload endpoints | Strict body size limits (10MB body, 50MB upload), rate limits, bounded batches. |
| **Collector Endpoint** | Unauthorized telemetry injection | Network attacker spoofing events | Dedicated bearer token required for collector ingestion; rate limiting; IP binding scoping. |
| **LLM Investigator** | Prompt Injection via log content | Attacker embeds LLM instructions in process command lines or usernames | System prompt strictly separated from untrusted event data; event payloads delimited and escaped; strict Pydantic schema validation on model responses. |
| **Analyst Interface** | Cross-Site Scripting (XSS) | Attacker embeds script tags in command lines or usernames | All log-derived strings rendered as plain escaped text in UI and reports; no `dangerouslySetInnerHTML`. |
| **Confidentiality** | Exposure of personal/sensitive host logs | Transmitting private logs to external AI providers | Host machine is never monitored; lab logs are isolated; optional pseudonymization tokenizes SIDs, usernames, and IPs before external API calls. |

## Trust Boundaries

1. **Untrusted Sensor Input:**
   All event channels (Security, Sysmon, PowerShell, System) and uploaded logs are treated as untrusted input. Any string field may be attacker-crafted.

2. **Network Perimeter:**
   The backend API binds to `127.0.0.1` by default. Only the ingestion endpoint (`/api/v1/ingest/events`) is exposed to the lab VM across an isolated host-only adapter.

3. **AI Layer Sandboxing:**
   The LLM agent loop is granted access only to read-only query tools. It possesses no tools for shell execution, arbitrary filesystem modification, or SQL generation.
