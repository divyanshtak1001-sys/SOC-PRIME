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


---

# SOC Prime — API Contracts (Phase P2 Additions)

> **Status:** Implemented in Phase P2.

## Dual-Listener Architecture
- **Control Plane API (`http://127.0.0.1:8000`):** Mounts all endpoints including read/investigation APIs, health, and collector status. Strictly bound to localhost.
- **Collector Endpoint (`http://192.168.56.1:8001`):** Mounts only health, `/api/v1/ingest/raw-xml`, and `/api/v1/collectors/` push routes. Bound exclusively to the host-only network adapter (`vboxnet0`).

---

## `POST /api/v1/ingest/raw-xml`

Ingests raw Windows Event XML envelopes from the PowerShell collector.

### Authentication & Limits
- **Auth:** `Authorization: Bearer <SOC_PRIME_COLLECTOR_TOKEN>`
- **Payload Size Limit:** Enforced via `RequestSizeLimitMiddleware` (default 10 MB) → `413 Content Too Large`
- **Batch Count Limit:** Max batch size enforced against `SOC_PRIME_MAX_BATCH_SIZE` → `400 Bad Request`
- **Rate Limiting:** Sliding window limiter → `429 Too Many Requests`
- **Fault Tolerance:** Transient database errors return `503 Service Unavailable` with `Retry-After: 5` header (never 500, ensuring collector does NOT advance its checkpoint)

### Request Contract (`RawXmlBatchRequest`)
```json
{
  "batch_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "collector_id": "win11-lab-vm-01",
  "events": [
    {
      "channel": "Security",
      "record_id": 1001,
      "raw_xml": "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>...</Event>"
    }
  ]
}
```

### Response Contract (`RawXmlBatchResponse`)
```json
{
  "batch_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "acknowledged": true,
  "received": 1,
  "accepted": 1,
  "duplicates": 0,
  "quarantined": 0,
  "status": "success",
  "results": [
    {
      "index": 0,
      "channel": "Security",
      "record_id": 1001,
      "outcome": "accepted",
      "event_uid": "evt-8f4b...",
      "error_message": null
    }
  ]
}
```

---

## `POST /api/v1/collectors/heartbeat`

Periodic heartbeat submitted by the Windows collector with per-channel lag metrics.

### Request Contract (`CollectorHeartbeatRequest`)
```json
{
  "collector_id": "win10-lab-vm-01",
  "host": "win10-lab-vm",
  "collector_version": "1.1.0",
  "status": "healthy",
  "channels": [
    {
      "channel": "Security",
      "last_record_id": 1050,
      "lag_events": 12
    }
  ],
  "resource_usage": {
    "cpu_time_seconds": 1.45,
    "working_set_mb": 48.2,
    "private_memory_mb": 42.1,
    "uptime_seconds": 300.0,
    "events_sent_session": 18,
    "last_successful_tx_utc": "2026-12-01T09:10:00Z",
    "process_priority": "BelowNormal"
  }
}
```
> Note: `resource_usage` is optional and backwards-compatible with P2 collectors.

### Response Contract (`CollectorStatusResponse`)
```json
{
  "collector_id": "win10-lab-vm-01",
  "host": "win10-lab-vm",
  "status": "healthy",
  "collector_version": "1.1.0",
  "last_seen_utc": "2026-12-01T09:15:00Z",
  "lag_seconds": 0.12,
  "total_lag_events": 12,
  "channels": [
    {
      "channel": "Security",
      "last_record_id": 1050,
      "lag_events": 12
    }
  ],
  "last_error": null,
  "resource_usage": {
    "cpu_time_seconds": 1.45,
    "working_set_mb": 48.2,
    "private_memory_mb": 42.1,
    "uptime_seconds": 300.0,
    "events_sent_session": 18,
    "last_successful_tx_utc": "2026-12-01T09:10:00Z",
    "process_priority": "BelowNormal"
  },
  "recent_notices": []
}
```

---

## `POST /api/v1/collectors/checkpoint-reset`

Records an idempotent channel notice when a log clear (1102/104) or EventRecordID regression is observed.

### Request Contract (`CheckpointResetRequest`)
```json
{
  "collector_id": "win11-lab-vm-01",
  "host": "win11-lab-vm",
  "channel": "Security",
  "previous_checkpoint": 5000,
  "observed_record_id": 1,
  "reason": "log_clear",
  "details": "Detected log clearing event ID 1102"
}
```

### Response Contract (`CollectorNotice`)
```json
{
  "notice_uid": "not-e3b0c442...",
  "collector_id": "win11-lab-vm-01",
  "channel": "Security",
  "reason": "log_clear",
  "previous_checkpoint": 5000,
  "observed_record_id": 1,
  "details": "Detected log clearing event ID 1102",
  "noticed_at_utc": "2026-11-30T10:15:30Z"
}
```

---

## `GET /api/v1/collectors` (Control Plane Only)
Returns all registered collectors, their health status, lag metrics, and recent notices.

---

## `GET /api/v1/collectors/quarantined` (Control Plane Only)
Lists recent quarantined raw XML event records with associated parsing/validation error details for analyst review.
