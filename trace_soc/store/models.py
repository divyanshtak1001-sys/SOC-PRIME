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
    )
