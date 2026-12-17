"""Normalized event schema and data contracts for SOC Prime.

Follows Section 6 of SOC_PRIME_BUILD_SPEC.md:
Normalized event fields:
- event_uid: deterministic sha256 identifier
- event_time_utc: event generation time from SystemTime in UTC
- original_timestamp: source timestamp string
- ingested_at_utc: time the event was received by backend
- source: 'collector' | 'upload' | 'wazuh'
- host: lowercased hostname
- channel: Windows event channel
- provider: provider name (e.g. Microsoft-Windows-Sysmon)
- event_id: integer event identifier
- record_id: integer record identifier
- data: EventData dictionary with canonical snake_case keys
- raw_sha256: SHA-256 hash of original raw XML/JSON text
- truncated: boolean flag if content was truncated by sensor
- raw: original raw XML or JSON text
- logon_type: Windows logon type integer (when present)
- sid: Security Identifier (when present)
- ingest_batch_id: batch identifier from ingestion
"""

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from trace_soc.timeutil import format_utc_ms, now_utc, parse_iso_utc
from trace_soc.uid import calculate_event_uid, calculate_raw_sha256

_ACRONYM_BOUNDARY_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_TO_SNAKE_RE = re.compile(r"([a-z0-9])([A-Z])")


def to_snake_case(name: str) -> str:
    """Convert camelCase or PascalCase string to snake_case cleanly, preserving acronyms."""
    # Replace any non-alphanumeric (spaces, hyphens, dots) with underscores
    s = re.sub(r"[\s.\-]+", "_", name)
    # Split acronym boundaries (e.g. HTTPServer -> HTTP_Server)
    s = _ACRONYM_BOUNDARY_RE.sub(r"\1_\2", s)
    # Split lowercase/digit to uppercase boundaries (e.g. ProcessGUID -> Process_GUID)
    s = _CAMEL_TO_SNAKE_RE.sub(r"\1_\2", s).lower()
    # Normalize multiple consecutive underscores
    return re.sub(r"_+", "_", s).strip("_")


def canonicalize_data(data: dict[str, Any]) -> dict[str, Any]:
    """Canonicalize dictionary keys to snake_case recursively."""
    result: dict[str, Any] = {}
    for k, v in data.items():
        snake_k = to_snake_case(str(k))
        if isinstance(v, dict):
            result[snake_k] = canonicalize_data(v)
        elif isinstance(v, list):
            result[snake_k] = [
                canonicalize_data(item) if isinstance(item, dict) else item for item in v
            ]
        else:
            result[snake_k] = v
    return result


class NormalizedEvent(BaseModel):
    """Normalized Windows event model according to Section 6.1."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    event_uid: str = Field(description="Deterministic sha256 identifier starting with 'evt-'")
    event_time_utc: datetime = Field(description="UTC event timestamp with millisecond precision")
    original_timestamp: str = Field(description="Original timestamp string from log source")
    ingested_at_utc: datetime = Field(
        default_factory=now_utc,
        description="UTC timestamp when the backend ingested the event",
    )
    source: Literal["collector", "upload", "wazuh"] = Field(
        default="collector", description="Telemetry source"
    )
    host: str = Field(description="Lowercased hostname")
    channel: str = Field(description="Windows event channel")
    provider: str | None = Field(default=None, description="Event provider name")
    event_id: int = Field(description="Windows Event ID")
    record_id: int = Field(description="EventRecordID within channel")
    data: dict[str, Any] = Field(
        default_factory=dict, description="EventData with canonical snake_case keys"
    )
    raw_sha256: str = Field(description="SHA-256 hash of raw event payload")
    truncated: bool = Field(default=False, description="Whether event content was truncated")
    raw: str = Field(description="Original raw XML or JSON text")
    logon_type: int | None = Field(
        default=None, description="Logon type where present (e.g. 2, 3, 10)"
    )
    sid: str | None = Field(default=None, description="User or process SID where present")
    ingest_batch_id: str | None = Field(
        default=None, description="Batch ID assigned by collector/uploader"
    )

    @field_validator("host", mode="before")
    @classmethod
    def normalize_host(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise TypeError("Host must be a string")
        v_str = str(v).strip().lower()
        if not v_str:
            raise ValueError("Host cannot be empty")
        return v_str

    @field_validator("event_time_utc", mode="before")
    @classmethod
    def validate_event_time(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return parse_iso_utc(v)
        if isinstance(v, datetime):
            if v.tzinfo is None:
                raise ValueError("event_time_utc must be timezone-aware")
            return v.astimezone(UTC)
        raise TypeError(f"Invalid event_time_utc type: {type(v).__name__}")

    @field_validator("ingested_at_utc", mode="before")
    @classmethod
    def validate_ingested_time(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return parse_iso_utc(v)
        if isinstance(v, datetime):
            if v.tzinfo is None:
                return v.replace(tzinfo=UTC)
            return v.astimezone(UTC)
        raise TypeError(f"Invalid ingested_at_utc type: {type(v).__name__}")

    @field_validator("data", mode="before")
    @classmethod
    def canonicalize_event_data(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            return {}
        return canonicalize_data(v)

    @model_validator(mode="after")
    def validate_integrity_and_uid(self) -> "NormalizedEvent":
        # Verify or populate raw_sha256
        expected_raw_hash = calculate_raw_sha256(self.raw)
        if self.raw_sha256 and self.raw_sha256.lower() != expected_raw_hash.lower():
            raise ValueError(
                f"raw_sha256 mismatch: provided '{self.raw_sha256}' does not match "
                f"hash of raw text '{expected_raw_hash}'"
            )
        if not self.raw_sha256:
            object.__setattr__(self, "raw_sha256", expected_raw_hash)

        # Verify or populate event_uid
        expected_uid = calculate_event_uid(
            host=self.host,
            channel=self.channel,
            record_id=self.record_id,
            event_time_utc=self.event_time_utc,
        )
        if self.event_uid and self.event_uid != expected_uid:
            raise ValueError(
                f"event_uid mismatch: provided '{self.event_uid}' does not match "
                f"deterministic formula '{expected_uid}'"
            )
        if not self.event_uid:
            object.__setattr__(self, "event_uid", expected_uid)

        return self

    def formatted_event_time(self) -> str:
        """Return formatted event time in UTC ISO 8601 millisecond format."""
        return format_utc_ms(self.event_time_utc)

    def core(self) -> dict[str, Any]:
        """Return canonical source-independent core fields for equivalence verification."""
        return {
            "event_uid": self.event_uid,
            "event_time_utc": self.formatted_event_time(),
            "host": self.host,
            "channel": self.channel,
            "provider": self.provider,
            "event_id": self.event_id,
            "record_id": self.record_id,
            "logon_type": self.logon_type,
            "sid": self.sid,
            "data": self.data,
        }


class EventFilter(BaseModel):
    """Filters for querying events in EventStore."""

    host: str | None = None
    host_contains: str | None = None
    channel: str | None = None
    channels: list[str] | None = None
    provider: str | None = None
    event_id: int | None = None
    event_ids: list[int] | None = None
    sid: str | None = None
    user: str | None = None
    source: str | None = None
    sources: list[str] | None = None
    process: str | None = None
    ip: str | None = None
    domain: str | None = None
    file_hash: str | None = None
    search: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    ingest_batch_id: str | None = None


class CompactEvent(BaseModel):
    """Lightweight event projection for collapsed event stream rows (raw XML omitted)."""

    event_uid: str
    event_time_utc: datetime
    ingested_at_utc: datetime
    source: Literal["collector", "upload", "wazuh"]
    host: str
    channel: str
    provider: str | None = None
    event_id: int
    record_id: int
    sid: str | None = None
    logon_type: int | None = None
    truncated: bool = False
    ingest_batch_id: str | None = None
    short_description: str
    user: str | None = None
    process: str | None = None
    parent_process: str | None = None
    network_summary: str | None = None
    domain: str | None = None
    file_hash: str | None = None
    data_preview: dict[str, Any] = Field(default_factory=dict)


class CompactEventSearchResponse(BaseModel):
    """Paginated lightweight event query response returned by GET /api/v1/events/compact."""

    events: list[CompactEvent]
    next_cursor: str | None = None
    total_matching: int = Field(ge=0)
    total_stored: int = Field(ge=0)


class EventSearchResponse(BaseModel):
    """Paginated event query response returned by GET /api/v1/events."""

    events: list[NormalizedEvent]
    next_cursor: str | None = None
    total_matching: int = Field(ge=0)


class EventChannelCount(BaseModel):
    """Per-channel event volume metric."""

    channel: str
    count: int = Field(ge=0)


class EventIdCount(BaseModel):
    """Per-EventID volume metric."""

    event_id: int
    count: int = Field(ge=0)


class EventHostCount(BaseModel):
    """Per-host event volume metric."""

    host: str
    count: int = Field(ge=0)


class EventTimeBucket(BaseModel):
    """Hourly bucketed event count derived from stored event_time_utc."""

    bucket_utc: datetime
    count: int = Field(ge=0)


class EventSummaryResponse(BaseModel):
    """Real backend telemetry summary returned by GET /api/v1/events/summary."""

    total_events: int = Field(ge=0)
    recent_15m_events: int = Field(ge=0)
    recent_1h_events: int = Field(ge=0)
    quarantined_count: int = Field(ge=0)
    latest_event_time_utc: datetime | None = None
    latest_ingested_at_utc: datetime | None = None
    channels: list[EventChannelCount] = Field(default_factory=list)
    top_event_ids: list[EventIdCount] = Field(default_factory=list)
    active_hosts: list[EventHostCount] = Field(default_factory=list)
    hourly_volume: list[EventTimeBucket] = Field(default_factory=list)


class BatchIngestRequest(BaseModel):
    """Batch ingestion request schema for pre-normalized events."""

    batch_id: str = Field(min_length=1, description="Unique batch identifier")
    events: list[NormalizedEvent] = Field(description="List of normalized events to ingest")


class BatchIngestResponse(BaseModel):
    """Batch ingestion response schema distinguishing accepted, duplicates, and errors."""

    batch_id: str
    status: Literal["success", "partial", "duplicate"]
    received: int
    accepted: int
    duplicates: int
    rejected: int
    errors: list[str] = Field(default_factory=list)


class RawXmlEventEnvelope(BaseModel):
    """Single raw Windows Event XML envelope submitted by the PowerShell collector."""

    channel: str = Field(min_length=1, description="Source Windows event channel name")
    record_id: int = Field(ge=0, description="Source EventRecordID reported by Get-WinEvent")
    raw_xml: str = Field(min_length=1, description="Unmodified raw <Event> XML from ToXml()")


class RawXmlBatchRequest(BaseModel):
    """Versioned raw Windows XML collector batch request."""

    batch_id: str = Field(min_length=1, max_length=128, description="Unique batch ID")
    collector_id: str = Field(min_length=1, max_length=128, description="Collector identifier")
    host: str | None = Field(default=None, description="Optional collector host hint")
    events: list[RawXmlEventEnvelope] = Field(
        min_length=1,
        description="List of raw XML event envelopes",
    )


class RawXmlEventResult(BaseModel):
    """Per-event durable terminal outcome inside a raw XML batch response."""

    index: int
    channel: str
    record_id: int
    outcome: Literal["accepted", "duplicate", "quarantined"]
    event_uid: str | None = None
    quarantine_uid: str | None = None
    error: str | None = None


class RawXmlBatchResponse(BaseModel):
    """Acknowledgment response for POST /api/v1/ingest/raw-xml.

    acknowledged=True only when every event in the batch reached a durable terminal
    outcome (accepted, duplicate, or quarantined) in SQLite.
    """

    batch_id: str
    status: Literal["success", "partial", "duplicate", "quarantined"]
    acknowledged: bool
    received: int
    accepted: int
    duplicates: int
    quarantined: int
    results: list[RawXmlEventResult]


class QuarantinedEvent(BaseModel):
    """Durable quarantine record for invalid or mismatched collector XML payloads."""

    quarantine_uid: str
    batch_id: str
    collector_id: str
    channel_hint: str
    record_id_hint: int
    raw_payload: str
    raw_sha256: str
    error_code: str
    error_detail: str
    quarantined_at_utc: datetime = Field(default_factory=now_utc)
    status: Literal["quarantined", "resolved", "discarded"] = "quarantined"


class ChannelCheckpointStatus(BaseModel):
    """Per-channel checkpoint and lag telemetry reported in collector heartbeats."""

    channel: str = Field(min_length=1)
    last_record_id: int = Field(ge=0)
    latest_channel_record_id: int | None = Field(default=None, ge=0)
    lag_events: int | None = Field(default=None, ge=0)
    last_poll_utc: datetime | None = None


class CollectorResourceUsage(BaseModel):
    """Measured endpoint sensor resource usage and transmission telemetry."""

    cpu_time_seconds: float | None = Field(default=None, ge=0.0)
    working_set_mb: float | None = Field(default=None, ge=0.0)
    private_memory_mb: float | None = Field(default=None, ge=0.0)
    uptime_seconds: float | None = Field(default=None, ge=0.0)
    events_sent_session: int | None = Field(default=None, ge=0)
    last_successful_tx_utc: datetime | None = None
    process_priority: str | None = Field(default=None, max_length=32)

    @field_validator("last_successful_tx_utc", mode="before")
    @classmethod
    def validate_last_tx_time(cls, v: Any) -> datetime | None:
        if v is None or v == "":
            return None
        if isinstance(v, str):
            return parse_iso_utc(v)
        if isinstance(v, datetime):
            if v.tzinfo is None:
                raise ValueError("last_successful_tx_utc must be timezone-aware")
            return v.astimezone(UTC)
        raise TypeError(f"Invalid last_successful_tx_utc type: {type(v).__name__}")


class CollectorHeartbeatRequest(BaseModel):
    """Heartbeat payload submitted periodically by the Windows collector."""

    collector_id: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1, max_length=128)
    collector_version: str = Field(default="1.0.0", max_length=64)
    status: Literal["healthy", "degraded"] = "healthy"
    channels: list[ChannelCheckpointStatus] = Field(default_factory=list)
    last_error: str | None = Field(default=None, max_length=1024)
    resource_usage: CollectorResourceUsage | None = None

    @field_validator("host", mode="before")
    @classmethod
    def normalize_heartbeat_host(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise TypeError("Host must be a string")
        cleaned = v.strip().lower()
        if not cleaned:
            raise ValueError("Host cannot be empty")
        return cleaned


class CheckpointResetRequest(BaseModel):
    """Notice submitted when a channel log clear or EventRecordID regression is detected."""

    collector_id: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1, max_length=128)
    channel: str = Field(min_length=1, max_length=128)
    previous_checkpoint: int | None = Field(default=None, ge=0)
    observed_record_id: int | None = Field(default=None, ge=0)
    reason: str = Field(min_length=1, max_length=128)
    details: str | None = Field(default=None, max_length=2048)
    noticed_at_utc: datetime = Field(default_factory=now_utc)

    @field_validator("host", mode="before")
    @classmethod
    def normalize_notice_host(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise TypeError("Host must be a string")
        cleaned = v.strip().lower()
        if not cleaned:
            raise ValueError("Host cannot be empty")
        return cleaned

    @field_validator("noticed_at_utc", mode="before")
    @classmethod
    def validate_noticed_time(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return parse_iso_utc(v)
        if isinstance(v, datetime):
            if v.tzinfo is None:
                raise ValueError("noticed_at_utc must be timezone-aware")
            return v.astimezone(UTC)
        raise TypeError(f"Invalid noticed_at_utc type: {type(v).__name__}")


class CollectorNotice(BaseModel):
    """Stored collector checkpoint reset or operational notice."""

    notice_uid: str
    collector_id: str
    host: str
    channel: str
    notice_type: str
    previous_checkpoint: int | None
    observed_record_id: int | None
    reason: str
    details: str | None
    noticed_at_utc: datetime
    received_at_utc: datetime


class CollectorStatusResponse(BaseModel):
    """Collector status view returned by GET /api/v1/collectors."""

    collector_id: str
    host: str
    status: str
    collector_version: str
    last_seen_utc: datetime
    lag_seconds: float
    total_lag_events: int
    channels: list[ChannelCheckpointStatus]
    last_error: str | None
    resource_usage: CollectorResourceUsage | None = None
    recent_notices: list[CollectorNotice] = Field(default_factory=list)
