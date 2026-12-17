# ADR-002 — UI Page Structure & Route Consolidation Policy

Status: **Accepted** (Phase P3 / Task-07, 2026-12-09)

## Context

`SOC_PRIME_BUILD_SPEC.md` §14 initially specified up to six V1 pages (`Live Events`, `Alerts`, `Case View`, `Collectors and Health`, `Upload and Analyze`, `Detection Analytics / Reports / Settings`). During P3 UI implementation (commit `f6ff44b`), `ui/src/App.tsx` was structured into 11 focused routes (`Overview`, `LiveMonitoring`, `UploadAnalyze`, `Findings`, `Alerts`, `ThreatCases`, `Investigation`, `AttackGraph`, `DetectionAnalytics`, `Reports`, `Settings`).

## Options Evaluated

1. **Delete 5 pages** to force `App.tsx` down to 6 routes (`Overview`/`Live`/`Alerts`/`Cases`/`Upload`/`Analytics`).
   - Risk: Discards finished UI components (`AttackGraph` Dagre renderer, `Settings` posture/endpoint inspector, `Investigation` workflow & provenance legend, `Findings` view) that were already built to avoid overcrowding single pages.
2. **Formally amend the V1 UI layout to keep the existing multi-view routes grouped under the 6 core operational domains**, while strictly enforcing:
   - Zero fake data, zero mock alerts, and zero placeholder metrics on unimplemented backend phases.
   - Honest empty/loading/error/disconnected states until P4–P9 backend APIs ship.
   - Accurate endpoint capability reporting (removing stale "Events API missing" copy).

## Decision

Adopt **Option 2**: retain the existing 11 modular routes mapped cleanly to the 6 core operational areas (1: Overview/Health, 2: Live Monitoring & Collectors, 3: Upload & Analyze, 4: Detection/Findings/Alerts/Analytics, 5: Threat Cases/Investigation/Attack Graph, 6: Reports & Settings).

## Consequences

- No working UI pages are deleted during stabilization.
- Unimplemented P4–P9 pages (`Findings`, `Alerts`, `ThreatCases`, `Investigation`, `AttackGraph`, `UploadAnalyze`, `DetectionAnalytics`, `Reports`) must strictly render honest empty states until their corresponding backend APIs are implemented and verified.
