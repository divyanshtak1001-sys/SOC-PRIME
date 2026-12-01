# SOC Prime — V1 Architecture Diagram

This package contains the architecture diagram in three useful formats:

- `SOC_Prime_Architecture_V1.png` — high-resolution image for viewing, sharing and embedding.
- `SOC_Prime_Architecture_V1.svg` — scalable vector diagram for editing in Inkscape, Figma or other SVG-compatible tools.
- `SOC_Prime_Architecture_V1.mmd` — Mermaid source for further diagram editing.

## V1 architecture notes

This diagram follows the current SOC Prime build specification:

- Dedicated Windows 11 lab VM.
- PowerShell 5.1 collector sending authenticated batches to the host FastAPI backend.
- EVTX, JSON/JSONL and defined-schema CSV upload mode.
- Shared normalization and deterministic detection pipeline.
- SQLite WAL through the EventStore interface in V1.
- Wazuh is not a V1 dependency; it remains an optional future source adapter.
- No automatic containment in V1.

The diagram is a design artifact, not evidence that components have already been implemented or tested.
