# SOC Prime — API Contracts (Phase P1)

> **Status:** Proposed for P1 Review (required before P2 collector implementation).

## `POST /api/v1/ingest/events`

### Authentication & Limits
- **Auth:** `Authorization: Bearer <SOC_PRIME_COLLECTOR_TOKEN>` (validated via `secrets.compare_digest`; never logged).
  - Missing or malformed scheme → `401 Unauthorized`
  - Invalid token → `403 Forbidden`
- **Payload Size Limit:** Enforced via `RequestSizeLimitMiddleware` (`SOC_PRIME_MAX_REQUEST_BODY_BYTES`, default 10 MB) → `413 Content Too Large`.
- **Batch Count Limit:** Enforced against `SOC_PRIME_MAX_BATCH_SIZE` (default 1000 events) → `400 Bad Request`.
- **Rate Limiting:** Sliding window (`SOC_PRIME_RATE_LIMIT_INGEST`, default 60 req/min) → `429 Too Many Requests` with `Retry-After`.

### Request Contract (`BatchIngestRequest`)
```json
{
  "batch_id": "string",
  "events": [
    {
      "event_uid": "evt-... (optional if computed, or verified if supplied)",
      "event_time_utc": "2026-11-30T10:00:00Z",
      "original_timestamp": "2026-11-30T10:00:00.0000000Z",
      "source": "collector",
      "host": "win11-vm",
      "channel": "Security",
      "provider": "Microsoft-Windows-Security-Auditing",
      "event_id": 4688,
      "record_id": 1001,
      "data": {},
      "raw_sha256": "... (optional if computed, or verified if supplied)",
      "truncated": false,
      "raw": "<Event>...</Event>",
      "logon_type": null,
      "sid": null,
      "ingest_batch_id": null
    }
  ]
}
```

### Proposed Response Contract (`BatchIngestResponse`) — PENDING REVIEW

```json
{
  "batch_id": "batch-001",
  "status": "success | partial | duplicate",
  "received": 10,
  "accepted": 8,
  "duplicates": 2,
  "rejected": 0,
  "errors": []
}
```

#### Semantics & Open Review Questions for P2 Collector
1. **Whole-batch Pydantic validation vs. per-event partial rejection:**
   - Currently in P1, Pydantic validates the entire `BatchIngestRequest` up front (`422 Unprocessable Entity` if any item violates schema, e.g., missing timezone or hash mismatch). Valid events in a batch are stored atomically, and duplicates (by `event_uid`) are counted in `duplicates`.
   - When all events are inserted (`accepted == received` and `duplicates == 0`), `status = "success"`.
   - When all events already exist (`accepted == 0` and `duplicates > 0`), `status = "duplicate"`.
   - When a mix of new and duplicate events is submitted, `status = "partial"`.
2. **Decision needed before P2:**
   - Should P1/P2 keep whole-batch `422` schema rejection (forcing collector retry/quarantine on malformed payload), OR switch to item-by-item validation inside the endpoint so valid events in a mixed valid+malformed batch are accepted while malformed items populate `rejected` and `errors`?
   - Note also: in P2, the PowerShell collector sends raw `<Event>` XML (`ToXml()`), so the backend will normalize XML → `NormalizedEvent` prior to storage (either via a raw-XML collector envelope or dual mode on `/ingest/events`). This contract decision should be confirmed before implementing P2.

## `GET /api/v1/health`
Returns backend readiness and SQLite WAL verification:
```json
{
  "status": "ok",
  "version": "0.1.0",
  "database": "connected",
  "wal_mode": true
}
```
