# AI investigation response schema, version 1.0

`trace_soc.llm.gemini.GeminiAnalysis` is the authoritative Pydantic response contract. The frontend mirror is `AssistantResponse.ai_analysis` in `ui/src/lib/types.ts`.

The provider response includes a concise summary, a bounded severity/confidence assessment, event UID references, hypotheses, suspicious behavior summaries, optional related entities and timeline, attack pattern and ATT&CK suggestions, investigation/containment recommendations, and data coverage/uncertainty. Optional lists default to empty during validation. No default inserts observations, entities, ATT&CK IDs, or evidence references.

The API validates output with Pydantic, restricts evidence references to event UIDs in the exact minimized context sent to the model, and attempts one constrained formatting repair when validation fails. A second validation failure returns deterministic evidence and `response_schema_invalid`; raw provider output and parser exceptions are not returned to the UI. Containment suggestions remain proposals and cannot execute actions.

Cloud context is bounded to 50 minimized event records and 30 deterministic finding summaries. Raw XML, exact hostnames, command lines, SIDs, and complete event field values are omitted. The API separately reports the number of eligible/evaluated events and how many evidence references were displayed.
