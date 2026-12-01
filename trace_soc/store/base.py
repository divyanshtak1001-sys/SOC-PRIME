"""EventStore abstract interface for SOC Prime storage layer.

Follows Section 9 of SOC_PRIME_BUILD_SPEC.md:
- add(event) -> bool (False on duplicate)
- get(uid) -> NormalizedEvent | None
- search(filters, cursor, limit) -> tuple[list[NormalizedEvent], str | None]
- iter_time_range(start, end, batch_size) -> Iterator[NormalizedEvent]
- count(filters) -> int

All storage implementations must stay behind this interface.
Routers and detection code must never issue raw SQL or know storage engine details.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import datetime

from trace_soc.schema import (
    CheckpointResetRequest,
    CollectorHeartbeatRequest,
    CollectorNotice,
    CollectorStatusResponse,
    EventFilter,
    EventSummaryResponse,
    NormalizedEvent,
    QuarantinedEvent,
)


class EventStore(ABC):
    """Abstract interface for event storage and retrieval."""

    @abstractmethod
    def add(self, event: NormalizedEvent) -> bool:
        """Add a single event idempotently.

        Returns:
            True if the event was inserted.
            False if the event already exists (duplicate event_uid).
        """
        ...

    @abstractmethod
    def add_batch(self, events: list[NormalizedEvent]) -> tuple[int, int]:
        """Add a batch of events within a transaction.

        Returns:
            tuple[int, int]: (accepted_count, duplicate_count)
        """
        ...

    @abstractmethod
    def add_mixed_batch(
        self,
        events: list[NormalizedEvent],
        quarantined: list[QuarantinedEvent],
    ) -> tuple[set[str], set[str]]:
        """Atomically persist valid events (skipping duplicates) and quarantined payloads.

        Returns:
            tuple[set[str], set[str]]: (newly_inserted_event_uids, duplicate_event_uids)
        """
        ...

    @abstractmethod
    def get(self, uid: str) -> NormalizedEvent | None:
        """Retrieve an event by its unique deterministic event_uid."""
        ...

    @abstractmethod
    def get_quarantined(self, quarantine_uid: str) -> QuarantinedEvent | None:
        """Retrieve a quarantined event record by quarantine_uid."""
        ...

    @abstractmethod
    def list_quarantined(self, limit: int = 100) -> list[QuarantinedEvent]:
        """List recent quarantined events."""
        ...

    @abstractmethod
    def record_heartbeat(self, heartbeat: CollectorHeartbeatRequest) -> CollectorStatusResponse:
        """Upsert collector heartbeat, channel checkpoints, and lag metrics."""
        ...

    @abstractmethod
    def record_checkpoint_reset(self, notice: CheckpointResetRequest) -> CollectorNotice:
        """Persist a collector checkpoint reset / log clear notice."""
        ...

    @abstractmethod
    def list_collectors(
        self, offline_threshold_seconds: int = 120
    ) -> list[CollectorStatusResponse]:
        """Return all registered collectors with computed lag and recent notices."""
        ...

    @abstractmethod
    def search(
        self,
        filters: EventFilter,
        cursor: str | None = None,
        limit: int = 50,
    ) -> tuple[list[NormalizedEvent], str | None]:
        """Search events with filtering and cursor pagination.

        Returns:
            tuple[list[NormalizedEvent], str | None]: List of events and next cursor.
        """
        ...

    @abstractmethod
    def iter_time_range(
        self,
        start: datetime,
        end: datetime,
        batch_size: int = 100,
    ) -> Iterator[NormalizedEvent]:
        """Stream events within a UTC time range ordered by event_time_utc."""
        ...

    @abstractmethod
    def count(self, filters: EventFilter | None = None) -> int:
        """Count total events matching the given filters."""
        ...

    @abstractmethod
    def iter_ingested_after(
        self,
        since_utc: datetime | None = None,
        after_id: int = 0,
        limit: int = 100,
    ) -> list[tuple[int, NormalizedEvent]]:
        """Return newly ingested (row_id, event) pairs in insertion order for SSE tailing."""
        ...

    @abstractmethod
    def get_event_summary(self, recent_minutes: int = 15) -> EventSummaryResponse:
        """Compute summary telemetry counts directly from stored events."""
        ...

    @abstractmethod
    def close(self) -> None:
        """Close storage resources."""
        ...
