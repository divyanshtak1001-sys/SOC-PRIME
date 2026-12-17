# ADR-001 — Detection backend: native evaluator vs pySigma

Status: **Accepted** (Phase P4, 2026-12-03)

## Context

`SOC_PRIME_BUILD_SPEC.md` §10.1 requires a decision gate: evaluate whether Sigma rules can run on
our normalized schema via (a) pySigma with a SQL backend, or (b) a custom evaluator for a defined
subset. The chosen engine must run **identically** for live collector events and uploaded events.

Hard constraints from the spec:
- Detection is deterministic code (R3); the LLM is never the detector.
- Same normalization path for live and upload (`trace_soc/normalize.py`).
- Rules live in Git with positive/negative fixtures; CI fails on rule regression.
- Pinned dependencies (R12); no dependency added merely for appearance.

## Options evaluated

**Option A — pySigma + SQLite/SQL backend.**
- pySigma core parses Sigma YAML into a query tree; a *backend* converts it to a target syntax.
- Maintained SQL backends target SQL-like DBs but are built around Sigma's *flat* key→value model.
- Our canonical schema nests EventData in a JSON `data` column with snake_case keys
  (`data.image`, `data.parent_image`, `data.command_line`), and several rules are **stateful**
  (threshold / sequence / distinct-count with group_by/window/cooldown) which Sigma core does not
  express natively — it would require a separate stateful layer regardless.
- Adopting SQL backends would either force a flattening migration of every field (large blast radius
  on a green, tested store) or double-maintain a field-mapping + SQL-emitter.

**Option B — native evaluator for a defined rule schema.**
- One rule file format covers both single-event and stateful rules.
- Matches directly against `NormalizedEvent` objects (post-normalization, snake_case `data`),
  so live and upload paths are literally the same code path.
- No SQL emission; no new heavyweight dependency; trivially unit-testable and portable to Postgres
  later (operates on the `EventStore` interface, not SQL).
- ATT&CK mapping, severity/confidence, dedup key, cooldown, false-positives, and fixtures are
  first-class fields.

## Decision

Adopt **Option B: a native, dependency-free rule evaluator** (`trace_soc/detect/`).

Rationale: correctness against our exact schema, one shared code path for live + upload,
stateful correlation as a first-class citizen, and zero risk to the pinned dependency set. The rule
YAML stays Sigma-*shaped* (logsource/event_id/field matchers) so community Sigma rules can be
translated into this schema later if desired; that translation is out of scope for P4.

## Consequences

- We own the matcher semantics; they are documented and covered by positive/negative tests.
- Field matching is case-insensitive for paths/values and exact for IDs/hashes, per §12.5 spirit.
- If, in a later phase, a maintained pySigma→SQL backend proves it can express our stateful rules
  with no schema flattening, this decision can be revisited via a new ADR.
