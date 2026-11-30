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

from trace_soc.schema import EventFilter, NormalizedEvent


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
    def get(self, uid: str) -> NormalizedEvent | None:
        """Retrieve an event by its unique deterministic event_uid."""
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
    def close(self) -> None:
        """Close storage resources."""
        ...
