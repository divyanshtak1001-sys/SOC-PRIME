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


class EventFilter(BaseModel):
    """Filters for querying events in EventStore."""

    host: str | None = None
    channel: str | None = None
    event_id: int | None = None
    sid: str | None = None
    source: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    ingest_batch_id: str | None = None


class BatchIngestRequest(BaseModel):
    """Batch ingestion request schema from collector or uploader."""

    batch_id: str = Field(description="Unique batch identifier")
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
