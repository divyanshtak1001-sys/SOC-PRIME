"""SQLite implementation of the EventStore interface for SOC Prime V1.

Enforces:
- SQLite in WAL mode
- SQLAlchemy transaction-safe operations
- Unique constraint on event_uid
- Indexes on event_time_utc, host, channel, event_id
- Cursor pagination and streaming time-range queries
"""

import base64
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    and_,
    create_engine,
    func,
    or_,
    select,
    text,
)
from sqlalchemy import (
    event as sa_event,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from trace_soc.schema import EventFilter, NormalizedEvent
from trace_soc.store.base import EventStore
from trace_soc.store.models import Base, EventModel


def _encode_cursor(dt: datetime, row_id: int) -> str:
    """Encode timestamp and ID into an opaque cursor string."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    payload = f"{dt.astimezone(UTC).isoformat()}|{row_id}"
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")


def _decode_cursor(cursor_str: str) -> tuple[datetime, int]:
    """Decode cursor string into UTC datetime and row ID."""
    try:
        raw = base64.urlsafe_b64decode(cursor_str.encode("ascii")).decode("utf-8")
        ts_part, id_part = raw.split("|", 1)
        dt = datetime.fromisoformat(ts_part).astimezone(UTC)
        return dt, int(id_part)
    except Exception as exc:
        raise ValueError(f"Malformed pagination cursor: {exc}") from exc


class SqliteEventStore(EventStore):
    """EventStore implementation backed by SQLite in WAL journal mode."""

    def __init__(
        self,
        db_url: str = "sqlite:///./soc_prime.db",
        echo: bool = False,
        create_tables_if_missing: bool = True,
    ) -> None:
        self.db_url = db_url
        self.is_sqlite = db_url.startswith("sqlite")

        # Create SQLAlchemy engine
        connect_args: dict[str, Any] = {}
        if self.is_sqlite:
            # check_same_thread=False allows multi-threaded requests in FastAPI
            connect_args["check_same_thread"] = False
            connect_args["timeout"] = 30.0

        self.engine = create_engine(db_url, echo=echo, connect_args=connect_args)

        # Enforce WAL mode and foreign keys on SQLite connection
        if self.is_sqlite:

            @sa_event.listens_for(self.engine, "connect")
            def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA foreign_keys=ON;")
                cursor.close()

        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        if create_tables_if_missing:
            Base.metadata.create_all(self.engine)

    def verify_wal_mode(self) -> bool:
        """Verify that SQLite is currently running in WAL journal mode."""
        if not self.is_sqlite:
            return True
        with self.engine.connect() as conn:
            result = conn.execute(text("PRAGMA journal_mode;")).scalar()
            return str(result).lower() == "wal"

    @staticmethod
    def _to_model(event: NormalizedEvent) -> EventModel:
        """Convert NormalizedEvent Pydantic schema to EventModel SQLAlchemy entity."""
        return EventModel(
            event_uid=event.event_uid,
            event_time_utc=event.event_time_utc.astimezone(UTC),
            original_timestamp=event.original_timestamp,
            ingested_at_utc=event.ingested_at_utc.astimezone(UTC),
            source=event.source,
            host=event.host,
            channel=event.channel,
            provider=event.provider,
            event_id=event.event_id,
            record_id=event.record_id,
            data=event.data,
            raw_sha256=event.raw_sha256,
            truncated=event.truncated,
            raw=event.raw,
            logon_type=event.logon_type,
            sid=event.sid,
            ingest_batch_id=event.ingest_batch_id,
        )

    @staticmethod
    def _to_schema(model: EventModel) -> NormalizedEvent:
        """Convert EventModel SQLAlchemy entity to NormalizedEvent Pydantic schema."""
        # Ensure data is parsed if stored as JSON string
        raw_data = model.data
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except Exception:
                raw_data = {}

        evt_time = model.event_time_utc
        if evt_time.tzinfo is None:
            evt_time = evt_time.replace(tzinfo=UTC)

        ingest_time = model.ingested_at_utc
        if ingest_time.tzinfo is None:
            ingest_time = ingest_time.replace(tzinfo=UTC)

        return NormalizedEvent(
            event_uid=model.event_uid,
            event_time_utc=evt_time,
            original_timestamp=model.original_timestamp,
            ingested_at_utc=ingest_time,
            source=model.source,  # type: ignore[arg-type]
            host=model.host,
            channel=model.channel,
            provider=model.provider,
            event_id=model.event_id,
            record_id=model.record_id,
            data=raw_data,
            raw_sha256=model.raw_sha256,
            truncated=model.truncated,
            raw=model.raw,
            logon_type=model.logon_type,
            sid=model.sid,
            ingest_batch_id=model.ingest_batch_id,
        )

    def add(self, event: NormalizedEvent) -> bool:
        """Add a single event idempotently."""
        with self.session_factory() as session:
            try:
                # Fast check for existing uid
                existing = session.execute(
                    select(EventModel.id).where(EventModel.event_uid == event.event_uid)
                ).scalar_one_or_none()
                if existing is not None:
                    return False

                model = self._to_model(event)
                session.add(model)
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False

    def add_batch(self, events: list[NormalizedEvent]) -> tuple[int, int]:
        """Add a batch of events within a single transaction.

        Returns:
            tuple[int, int]: (accepted_count, duplicate_count)
        """
        if not events:
            return 0, 0

        accepted = 0
        duplicates = 0
        seen_uids_in_batch: set[str] = set()

        with self.session_factory() as session:
            # Query existing uids for this batch in one round-trip
            uids = [e.event_uid for e in events]
            existing_uids = set(
                session.execute(select(EventModel.event_uid).where(EventModel.event_uid.in_(uids)))
                .scalars()
                .all()
            )

            for event in events:
                if event.event_uid in existing_uids or event.event_uid in seen_uids_in_batch:
                    duplicates += 1
                    continue

                seen_uids_in_batch.add(event.event_uid)
                session.add(self._to_model(event))
                accepted += 1

            if accepted > 0:
                try:
                    session.commit()
                except IntegrityError:
                    session.rollback()
                    # Fallback to individual insertion if concurrent write raced
                    accepted = 0
                    duplicates = 0
                    for event in events:
                        if self.add(event):
                            accepted += 1
                        else:
                            duplicates += 1

        return accepted, duplicates

    def get(self, uid: str) -> NormalizedEvent | None:
        """Retrieve an event by event_uid."""
        with self.session_factory() as session:
            model = session.execute(
                select(EventModel).where(EventModel.event_uid == uid)
            ).scalar_one_or_none()
            if model is None:
                return None
            return self._to_schema(model)

    def _apply_filters(self, query: Any, filters: EventFilter) -> Any:
        """Apply EventFilter criteria to a SQLAlchemy query."""
        if filters.host:
            query = query.where(EventModel.host == filters.host.lower())
        if filters.channel:
            query = query.where(EventModel.channel == filters.channel)
        if filters.event_id is not None:
            query = query.where(EventModel.event_id == filters.event_id)
        if filters.sid:
            query = query.where(EventModel.sid == filters.sid)
        if filters.source:
            query = query.where(EventModel.source == filters.source)
        if filters.ingest_batch_id:
            query = query.where(EventModel.ingest_batch_id == filters.ingest_batch_id)
        if filters.start_time:
            query = query.where(EventModel.event_time_utc >= filters.start_time.astimezone(UTC))
        if filters.end_time:
            query = query.where(EventModel.event_time_utc <= filters.end_time.astimezone(UTC))
        return query

    def search(
        self,
        filters: EventFilter,
        cursor: str | None = None,
        limit: int = 50,
    ) -> tuple[list[NormalizedEvent], str | None]:
        """Search events with cursor-based pagination."""
        if limit <= 0:
            limit = 50
        limit = min(limit, 500)

        with self.session_factory() as session:
            stmt = select(EventModel)
            stmt = self._apply_filters(stmt, filters)

            # Apply cursor condition if provided
            if cursor:
                cursor_time, cursor_id = _decode_cursor(cursor)
                stmt = stmt.where(
                    or_(
                        EventModel.event_time_utc < cursor_time,
                        and_(
                            EventModel.event_time_utc == cursor_time,
                            EventModel.id < cursor_id,
                        ),
                    )
                )

            # Order by time descending, then id descending
            stmt = stmt.order_by(EventModel.event_time_utc.desc(), EventModel.id.desc())
            # Fetch one extra row to determine if next page exists
            stmt = stmt.limit(limit + 1)

            rows = session.execute(stmt).scalars().all()

            next_cursor = None
            if len(rows) > limit:
                last_included = rows[limit - 1]
                next_cursor = _encode_cursor(last_included.event_time_utc, last_included.id)
                rows = rows[:limit]

            events = [self._to_schema(r) for r in rows]
            return events, next_cursor

    def iter_time_range(
        self,
        start: datetime,
        end: datetime,
        batch_size: int = 100,
    ) -> Iterator[NormalizedEvent]:
        """Stream events within a time range ordered chronologically."""
        start_utc = start.astimezone(UTC)
        end_utc = end.astimezone(UTC)
        last_time = start_utc
        last_id = -1

        while True:
            with self.session_factory() as session:
                stmt = (
                    select(EventModel)
                    .where(
                        and_(
                            EventModel.event_time_utc >= start_utc,
                            EventModel.event_time_utc <= end_utc,
                            or_(
                                EventModel.event_time_utc > last_time,
                                and_(
                                    EventModel.event_time_utc == last_time,
                                    EventModel.id > last_id,
                                ),
                            ),
                        )
                    )
                    .order_by(EventModel.event_time_utc.asc(), EventModel.id.asc())
                    .limit(batch_size)
                )
                rows = session.execute(stmt).scalars().all()
                if not rows:
                    break

                for r in rows:
                    yield self._to_schema(r)

                last_row = rows[-1]
                last_time = last_row.event_time_utc
                last_id = last_row.id

    def count(self, filters: EventFilter | None = None) -> int:
        """Count total events matching the filter criteria."""
        with self.session_factory() as session:
            stmt = select(func.count(EventModel.id))
            if filters is not None:
                stmt = self._apply_filters(stmt, filters)
            result = session.execute(stmt).scalar()
            return int(result or 0)

    def close(self) -> None:
        """Dispose the SQLAlchemy engine."""
        self.engine.dispose()
