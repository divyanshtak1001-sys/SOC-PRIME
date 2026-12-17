"""SQLAlchemy ORM models for SOC Prime storage layer.

Follows Section 6.5 of SOC_PRIME_BUILD_SPEC.md:
Schema is designed for SQLite in V1, with portable types compatible with PostgreSQL.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base class for SQLAlchemy models."""

    pass


class EventModel(Base):
    """SQLAlchemy model for the 'events' table."""

    __tablename__ = "events"

    # Internal surrogate key for deterministic cursor pagination
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # Core identification
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    event_time_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    original_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    ingested_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="collector")

    # Endpoint metadata
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provider: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    record_id: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # Event contents
    data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    raw_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    raw: Mapped[str] = mapped_column(Text, nullable=False)

    # Security context
    logon_type: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    ingest_batch_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    __table_args__ = (
        Index("ix_events_time_host", "event_time_utc", "host"),
        Index("ix_events_channel_event_id", "channel", "event_id"),
        Index("ix_events_ingested_id", "ingested_at_utc", "id"),
        Index("ix_events_host_time_id", "host", "event_time_utc", "id"),
        Index("ix_events_time_id", "event_time_utc", "id"),
        Index("ix_events_provider", "provider"),
        Index("ix_events_source", "source"),
    )


class QuarantinedEventModel(Base):
    """Durable quarantine storage for invalid, mismatched, or unparseable raw events."""

    __tablename__ = "quarantined_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    quarantine_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    batch_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    collector_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel_hint: Mapped[str] = mapped_column(String(128), nullable=False)
    record_id_hint: Mapped[int] = mapped_column(BigInteger, nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    raw_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    error_detail: Mapped[str] = mapped_column(Text, nullable=False)
    quarantined_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="quarantined")


class CollectorModel(Base):
    """Tracks registered Windows collectors, heartbeats, and channel lag."""

    __tablename__ = "collectors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    collector_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="healthy")
    collector_version: Mapped[str] = mapped_column(String(64), nullable=False, default="1.0.0")
    last_seen_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    channels_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    total_lag_events: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    resource_usage_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class CollectorNoticeModel(Base):
    """Tracks collector operational notices such as log clears and checkpoint resets."""

    __tablename__ = "collector_notices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    notice_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    collector_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    notice_type: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_checkpoint: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    observed_record_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    reason: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    noticed_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )


class AlertModel(Base):
    """Persistent lifecycle state for deterministic, evidence-backed alerts."""

    __tablename__ = "alerts"

    alert_uid: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    first_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    event_uids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    correlation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new", index=True)
    verdict: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unreviewed", server_default="unreviewed", index=True
    )
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    history_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)

    __table_args__ = (
        Index("ix_alerts_last_seen_status", "last_seen_utc", "status"),
        Index("ix_alerts_last_seen_severity", "last_seen_utc", "severity"),
    )


class ThreatCaseModel(Base):
    """Persistent case snapshot and analyst lifecycle history."""

    __tablename__ = "threat_cases"

    case_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    finding_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_uids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    notes_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    history_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    first_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ix_cases_last_seen_status", "last_seen_utc", "status"),)


class ReportModel(Base):
    """Immutable generated report snapshots with source evidence references."""

    __tablename__ = "reports"

    report_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    report_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    start_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    end_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
