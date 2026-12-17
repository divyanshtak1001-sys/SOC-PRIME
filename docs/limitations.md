# SOC Prime — System Limitations and Scope

## Project Status and Scope

SOC Prime is an evidence-first, AI-assisted Windows security monitoring and investigation system developed as an academic and engineering portfolio project.

- **Non-production:** It is not a certified commercial SIEM/EDR, nor an enterprise product. No warranty of completeness or production readiness is provided.
- **Dataset Scope:** Evaluation metrics and detection benchmarks apply to documented test datasets. They do not establish coverage of arbitrary Windows endpoints or corporate network behavior.

## Known Architecture & Technical Boundaries

1. **No Automatic Containment (V1):**
   - The system does not isolate hosts, terminate processes, block IPs, or disable accounts automatically.
   - All response recommendations require explicit human authorization.

2. **Storage Architecture (V1):**
   - V1 uses SQLite in WAL mode via SQLAlchemy and Alembic.
   - While adequate for lab monitoring and historical upload workloads, it does not provide distributed clustering or multi-terabyte log retention.

3. **Sensor Scope:**
   - The native event sensor supports Windows 10/11. Event availability depends on the host's existing audit configuration and optional components.
   - Pktmon packet capture ingestion is not implemented. Sysmon network events are available only when Sysmon is already installed and configured.
   - Linux monitoring and Wazuh server infrastructure are out of scope for V1.

4. **Telemetry and Event Record ID Limits:**
   - `EventRecordID` is sequential per channel but resets when event logs are cleared (`1102` / `104`) or rotated.
   - The collector detects resets and logs a checkpoint notice, but high-volume rotations require careful timestamp-based disambiguation.

5. **LLM Reasoning & Non-Determinism:**
   - LLMs can hallucinate or omit context. SOC Prime mitigates this by requiring `event_uid` citations and programmatic field-level verification in Python code.
   - LLM output that fails verification is flagged as unsupported.
