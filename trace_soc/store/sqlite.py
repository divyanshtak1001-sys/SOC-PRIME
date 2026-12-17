"""SQLite implementation of the EventStore interface for SOC Prime V1.

Enforces:
- SQLite in WAL mode
- SQLAlchemy transaction-safe operations
- Unique constraint on event_uid
- Indexes on event_time_utc, host, channel, event_id
- Cursor pagination and streaming time-range queries
"""

import base64
import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    String,
    and_,
    cast,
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

from trace_soc.schema import (
    ChannelCheckpointStatus,
    CheckpointResetRequest,
    CollectorHeartbeatRequest,
    CollectorNotice,
    CollectorResourceUsage,
    CollectorStatusResponse,
    EventChannelCount,
    EventFilter,
    EventHostCount,
    EventIdCount,
    EventSummaryResponse,
    EventTimeBucket,
    NormalizedEvent,
    QuarantinedEvent,
)
from trace_soc.store.base import EventStore
from trace_soc.store.models import (
    Base,
    CollectorModel,
    CollectorNoticeModel,
    EventModel,
    QuarantinedEventModel,
)
from trace_soc.timeutil import now_utc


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

        pool_options: dict[str, int] = {}
        if self.is_sqlite and ":memory:" not in db_url:
            pool_options = {"pool_size": 5, "max_overflow": 10, "pool_timeout": 30}
        self.engine = create_engine(db_url, echo=echo, connect_args=connect_args, **pool_options)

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
            if self.is_sqlite:
                with self.engine.begin() as conn:
                    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_provider ON events (provider)"))
                    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_source ON events (source)"))

    def verify_wal_mode(self) -> bool:
        """Verify that SQLite is currently running in WAL journal mode."""
        if not self.is_sqlite:
            return True
        with self.engine.connect() as conn:
            result = conn.execute(text("PRAGMA journal_mode;")).scalar()
            return str(result).lower() == "wal"

    def get_migration_version(self) -> str | None:
        """Return the current Alembic migration revision if alembic_version exists."""
        try:
            with self.engine.connect() as conn:
                row = conn.execute(
                    text("SELECT version_num FROM alembic_version LIMIT 1;")
                ).scalar()
                return str(row) if row else None
        except Exception:
            return None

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

    def get_many(self, uids: list[str]) -> list[NormalizedEvent]:
        """Retrieve multiple stored events by event_uid in chronological order."""
        if not uids:
            return []
        unique_uids = list(dict.fromkeys(uids))
        rows: list[EventModel] = []
        with self.session_factory() as session:
            for offset in range(0, len(unique_uids), 500):
                chunk = unique_uids[offset : offset + 500]
                rows.extend(
                    session.execute(select(EventModel).where(EventModel.event_uid.in_(chunk)))
                    .scalars()
                    .all()
                )
        events = [self._to_schema(row) for row in rows]
        events.sort(key=lambda ev: ev.event_time_utc)
        return events

    def get_filter_facets(self, sample_limit: int = 200) -> dict[str, Any]:
        """Return indexed distinct filter facets and recent entity suggestions."""
        with self.session_factory() as session:
            hosts = [
                str(row[0])
                for row in session.execute(
                    select(EventModel.host, func.count(EventModel.id))
                    .group_by(EventModel.host)
                    .order_by(func.count(EventModel.id).desc())
                    .limit(30)
                ).all()
                if row[0]
            ]
            channels = [
                str(row[0])
                for row in session.execute(
                    select(EventModel.channel, func.count(EventModel.id))
                    .group_by(EventModel.channel)
                    .order_by(func.count(EventModel.id).desc())
                    .limit(30)
                ).all()
                if row[0]
            ]
            providers = [
                str(row[0])
                for row in session.execute(
                    select(EventModel.provider, func.count(EventModel.id))
                    .where(EventModel.provider.is_not(None))
                    .group_by(EventModel.provider)
                    .order_by(func.count(EventModel.id).desc())
                    .limit(30)
                ).all()
                if row[0]
            ]
            event_ids = [
                int(row[0])
                for row in session.execute(
                    select(EventModel.event_id, func.count(EventModel.id))
                    .group_by(EventModel.event_id)
                    .order_by(func.count(EventModel.id).desc())
                    .limit(25)
                ).all()
            ]
            sources = [
                str(row[0])
                for row in session.execute(
                    select(EventModel.source).distinct().limit(10)
                ).all()
                if row[0]
            ]
            recent_data_rows = session.execute(
                select(EventModel.data, EventModel.sid)
                .order_by(EventModel.id.desc())
                .limit(sample_limit)
            ).all()

        users: set[str] = set()
        processes: set[str] = set()
        ips: set[str] = set()
        domains: set[str] = set()
        for raw_data, sid in recent_data_rows:
            if sid and sid not in {"-", "S-1-5-18"}:
                users.add(str(sid))
            data = raw_data
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except Exception:
                    data = {}
            if not isinstance(data, dict):
                continue
            for uk in ("target_user_name", "subject_user_name", "user", "account_name"):
                u = data.get(uk)
                if isinstance(u, str) and u.strip() and u.strip() not in {"-", "SYSTEM"}:
                    users.add(u.strip())
            for pk in ("image", "process_name", "new_process_name"):
                p = data.get(pk)
                if isinstance(p, str) and p.strip():
                    processes.add(p.strip().rsplit("\\", 1)[-1])
            for ik in ("source_ip", "destination_ip", "ip_address", "src_ip", "dest_ip"):
                ip = data.get(ik)
                if isinstance(ip, str) and ip.strip() and ip.strip() != "-":
                    ips.add(ip.strip())
            for dk in ("query_name", "query_name_full", "domain_name"):
                dom = data.get(dk)
                if isinstance(dom, str) and dom.strip() and dom.strip() != "-":
                    domains.add(dom.strip())

        return {
            "hosts": hosts,
            "channels": channels,
            "providers": providers,
            "event_ids": event_ids,
            "sources": sources,
            "users": sorted(users)[:25],
            "processes": sorted(processes)[:25],
            "ips": sorted(ips)[:25],
            "domains": sorted(domains)[:25],
        }

    @staticmethod
    def _escape_like(term: str) -> str:
        """Escape SQL LIKE wildcard characters to prevent wildcard injection."""
        return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def _apply_filters(self, query: Any, filters: EventFilter) -> Any:
        """Apply EventFilter criteria to a SQLAlchemy query."""
        if filters.host:
            query = query.where(EventModel.host == filters.host.lower())
        if filters.host_contains:
            pat = f"%{self._escape_like(filters.host_contains.strip().lower())}%"
            query = query.where(EventModel.host.ilike(pat, escape="\\"))
        if filters.channel:
            query = query.where(EventModel.channel == filters.channel)
        if filters.channels:
            query = query.where(EventModel.channel.in_(filters.channels))
        if filters.provider:
            pat = f"%{self._escape_like(filters.provider.strip())}%"
            query = query.where(EventModel.provider.ilike(pat, escape="\\"))
        if filters.event_id is not None:
            query = query.where(EventModel.event_id == filters.event_id)
        if filters.event_ids:
            query = query.where(EventModel.event_id.in_(filters.event_ids))
        if filters.sid:
            query = query.where(EventModel.sid == filters.sid)
        if filters.source:
            query = query.where(EventModel.source == filters.source)
        if filters.sources:
            query = query.where(EventModel.source.in_(filters.sources))
        if filters.ingest_batch_id:
            query = query.where(EventModel.ingest_batch_id == filters.ingest_batch_id)
        if filters.start_time:
            query = query.where(EventModel.event_time_utc >= filters.start_time.astimezone(UTC))
        if filters.end_time:
            query = query.where(EventModel.event_time_utc <= filters.end_time.astimezone(UTC))
        if filters.user:
            cleaned = filters.user.strip()
            pat = f"%{self._escape_like(cleaned)}%"
            query = query.where(
                or_(
                    EventModel.sid == cleaned,
                    EventModel.sid.ilike(pat, escape="\\"),
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
        if filters.process:
            pat = f"%{self._escape_like(filters.process.strip())}%"
            query = query.where(
                or_(
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
        if filters.ip:
            pat = f"%{self._escape_like(filters.ip.strip())}%"
            query = query.where(
                or_(
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
        if filters.domain:
            pat = f"%{self._escape_like(filters.domain.strip())}%"
            query = query.where(
                or_(
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
        if filters.file_hash:
            pat = f"%{self._escape_like(filters.file_hash.strip())}%"
            query = query.where(
                or_(
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
        if filters.search:
            pat = f"%{self._escape_like(filters.search.strip())}%"
            query = query.where(
                or_(
                    EventModel.event_uid.ilike(pat, escape="\\"),
                    EventModel.host.ilike(pat, escape="\\"),
                    EventModel.channel.ilike(pat, escape="\\"),
                    EventModel.provider.ilike(pat, escape="\\"),
                    EventModel.sid.ilike(pat, escape="\\"),
                    cast(EventModel.event_id, String).ilike(pat, escape="\\"),
                    cast(EventModel.data, String).ilike(pat, escape="\\"),
                    EventModel.raw.ilike(pat, escape="\\"),
                )
            )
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

    def iter_search(
        self,
        filters: EventFilter,
        batch_size: int = 500,
        max_events: int = 50_000,
    ) -> Iterator[NormalizedEvent]:
        """Stream filtered events in event-time order with a visible bounded ceiling."""
        yielded = 0
        last_time = filters.start_time.astimezone(UTC) if filters.start_time else datetime.min.replace(tzinfo=UTC)
        last_id = -1
        while yielded < max_events:
            with self.session_factory() as session:
                stmt = select(EventModel)
                stmt = self._apply_filters(stmt, filters)
                stmt = stmt.where(
                    or_(
                        EventModel.event_time_utc > last_time,
                        and_(EventModel.event_time_utc == last_time, EventModel.id > last_id),
                    )
                )
                rows = session.execute(
                    stmt.order_by(EventModel.event_time_utc.asc(), EventModel.id.asc()).limit(
                        min(batch_size, max_events - yielded)
                    )
                ).scalars().all()
                if not rows:
                    break
                for row in rows:
                    yield self._to_schema(row)
                yielded += len(rows)
                last_time, last_id = rows[-1].event_time_utc, rows[-1].id

    def count(self, filters: EventFilter | None = None) -> int:
        """Count total events matching the filter criteria."""
        with self.session_factory() as session:
            stmt = select(func.count(EventModel.id))
            if filters is not None:
                stmt = self._apply_filters(stmt, filters)
            result = session.execute(stmt).scalar()
            return int(result or 0)

    def iter_ingested_after(
        self,
        since_utc: datetime | None = None,
        after_id: int = 0,
        limit: int = 100,
    ) -> list[tuple[int, NormalizedEvent]]:
        """Return newly ingested (row_id, event) pairs ordered by autoincrement id."""
        capped = max(1, min(limit, 500))
        with self.session_factory() as session:
            stmt = select(EventModel).where(EventModel.id > after_id)
            if after_id <= 0 and since_utc is not None:
                stmt = stmt.where(EventModel.ingested_at_utc >= since_utc.astimezone(UTC))
            stmt = stmt.order_by(EventModel.id.asc()).limit(capped)
            rows = session.execute(stmt).scalars().all()
            return [(r.id, self._to_schema(r)) for r in rows]

    def get_event_summary(self, recent_minutes: int = 15) -> EventSummaryResponse:
        """Compute real telemetry counts and distributions directly from SQLite."""
        now = now_utc()
        recent_cutoff = now - timedelta(minutes=max(1, recent_minutes))
        hour_cutoff = now - timedelta(hours=1)
        day_cutoff = now - timedelta(hours=24)

        with self.session_factory() as session:
            total_events = int(session.execute(select(func.count(EventModel.id))).scalar() or 0)
            recent_15m = int(
                session.execute(
                    select(func.count(EventModel.id)).where(
                        EventModel.ingested_at_utc >= recent_cutoff
                    )
                ).scalar()
                or 0
            )
            recent_1h = int(
                session.execute(
                    select(func.count(EventModel.id)).where(
                        EventModel.ingested_at_utc >= hour_cutoff
                    )
                ).scalar()
                or 0
            )
            quarantined_count = int(
                session.execute(select(func.count(QuarantinedEventModel.id))).scalar() or 0
            )

            latest_evt_time = session.execute(select(func.max(EventModel.event_time_utc))).scalar()
            latest_ingested = session.execute(select(func.max(EventModel.ingested_at_utc))).scalar()

            if latest_evt_time is not None and latest_evt_time.tzinfo is None:
                latest_evt_time = latest_evt_time.replace(tzinfo=UTC)
            if latest_ingested is not None and latest_ingested.tzinfo is None:
                latest_ingested = latest_ingested.replace(tzinfo=UTC)

            ch_rows = session.execute(
                select(EventModel.channel, func.count(EventModel.id))
                .group_by(EventModel.channel)
                .order_by(func.count(EventModel.id).desc())
                .limit(20)
            ).all()
            channels = [EventChannelCount(channel=str(c), count=int(n)) for c, n in ch_rows]

            eid_rows = session.execute(
                select(EventModel.event_id, func.count(EventModel.id))
                .group_by(EventModel.event_id)
                .order_by(func.count(EventModel.id).desc())
                .limit(10)
            ).all()
            top_event_ids = [EventIdCount(event_id=int(e), count=int(n)) for e, n in eid_rows]

            host_rows = session.execute(
                select(EventModel.host, func.count(EventModel.id))
                .group_by(EventModel.host)
                .order_by(func.count(EventModel.id).desc())
                .limit(10)
            ).all()
            active_hosts = [EventHostCount(host=str(h), count=int(n)) for h, n in host_rows]

            # Aggregate hourly volume inside SQLite instead of materializing every timestamp.
            recent_times = session.execute(
                select(
                    func.strftime("%Y-%m-%dT%H:00:00", EventModel.event_time_utc),
                    func.count(EventModel.id),
                )
                .where(EventModel.event_time_utc >= day_cutoff)
                .group_by(func.strftime("%Y-%m-%dT%H:00:00", EventModel.event_time_utc))
            ).all()
            bucket_counts: dict[datetime, int] = {}
            for bucket, count in recent_times:
                if not bucket:
                    continue
                hour_dt = datetime.fromisoformat(str(bucket)).replace(tzinfo=UTC)
                bucket_counts[hour_dt] = int(count)
            hourly_volume = [
                EventTimeBucket(bucket_utc=b, count=cnt) for b, cnt in sorted(bucket_counts.items())
            ]

            return EventSummaryResponse(
                total_events=total_events,
                recent_15m_events=recent_15m,
                recent_1h_events=recent_1h,
                quarantined_count=quarantined_count,
                latest_event_time_utc=latest_evt_time,
                latest_ingested_at_utc=latest_ingested,
                channels=channels,
                top_event_ids=top_event_ids,
                active_hosts=active_hosts,
                hourly_volume=hourly_volume,
            )

    def close(self) -> None:
        """Dispose the SQLAlchemy engine."""
        self.engine.dispose()

    def add_mixed_batch(
        self,
        events: list[NormalizedEvent],
        quarantined: list[QuarantinedEvent],
    ) -> tuple[set[str], set[str]]:
        """Atomically persist valid normalized events and quarantined raw payloads."""
        accepted_uids: set[str] = set()
        duplicate_uids: set[str] = set()
        seen_uids: set[str] = set()
        seen_quids: set[str] = set()

        with self.session_factory() as session:
            if events:
                uids = [e.event_uid for e in events]
                existing_uids = set(
                    session.execute(
                        select(EventModel.event_uid).where(EventModel.event_uid.in_(uids))
                    )
                    .scalars()
                    .all()
                )
            else:
                existing_uids = set()

            if quarantined:
                quids = [q.quarantine_uid for q in quarantined]
                existing_quids = set(
                    session.execute(
                        select(QuarantinedEventModel.quarantine_uid).where(
                            QuarantinedEventModel.quarantine_uid.in_(quids)
                        )
                    )
                    .scalars()
                    .all()
                )
            else:
                existing_quids = set()

            for event in events:
                if event.event_uid in existing_uids or event.event_uid in seen_uids:
                    duplicate_uids.add(event.event_uid)
                    continue
                seen_uids.add(event.event_uid)
                accepted_uids.add(event.event_uid)
                session.add(self._to_model(event))

            for q in quarantined:
                if q.quarantine_uid in existing_quids or q.quarantine_uid in seen_quids:
                    continue
                seen_quids.add(q.quarantine_uid)
                session.add(
                    QuarantinedEventModel(
                        quarantine_uid=q.quarantine_uid,
                        batch_id=q.batch_id,
                        collector_id=q.collector_id,
                        channel_hint=q.channel_hint,
                        record_id_hint=q.record_id_hint,
                        raw_payload=q.raw_payload,
                        raw_sha256=q.raw_sha256,
                        error_code=q.error_code,
                        error_detail=q.error_detail,
                        quarantined_at_utc=q.quarantined_at_utc.astimezone(UTC),
                        status=q.status,
                    )
                )

            session.commit()

        return accepted_uids, duplicate_uids

    @staticmethod
    def _to_quarantined_schema(model: QuarantinedEventModel) -> QuarantinedEvent:
        q_time = model.quarantined_at_utc
        if q_time.tzinfo is None:
            q_time = q_time.replace(tzinfo=UTC)
        return QuarantinedEvent(
            quarantine_uid=model.quarantine_uid,
            batch_id=model.batch_id,
            collector_id=model.collector_id,
            channel_hint=model.channel_hint,
            record_id_hint=model.record_id_hint,
            raw_payload=model.raw_payload,
            raw_sha256=model.raw_sha256,
            error_code=model.error_code,
            error_detail=model.error_detail,
            quarantined_at_utc=q_time,
            status=model.status,  # type: ignore[arg-type]
        )

    def get_quarantined(self, quarantine_uid: str) -> QuarantinedEvent | None:
        """Retrieve a quarantined event record by quarantine_uid."""
        with self.session_factory() as session:
            model = session.execute(
                select(QuarantinedEventModel).where(
                    QuarantinedEventModel.quarantine_uid == quarantine_uid
                )
            ).scalar_one_or_none()
            if model is None:
                return None
            return self._to_quarantined_schema(model)

    def list_quarantined(self, limit: int = 100) -> list[QuarantinedEvent]:
        """List recent quarantined events ordered newest first."""
        capped = max(1, min(limit, 500))
        with self.session_factory() as session:
            rows = (
                session.execute(
                    select(QuarantinedEventModel)
                    .order_by(QuarantinedEventModel.id.desc())
                    .limit(capped)
                )
                .scalars()
                .all()
            )
            return [self._to_quarantined_schema(r) for r in rows]

    @staticmethod
    def _build_collector_status(
        model: CollectorModel,
        notices: list[CollectorNotice],
        offline_threshold_seconds: int,
    ) -> CollectorStatusResponse:
        last_seen = model.last_seen_utc
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=UTC)
        lag_seconds = max(0.0, (now_utc() - last_seen).total_seconds())
        effective_status = "offline" if lag_seconds > offline_threshold_seconds else model.status
        raw_channels = model.channels_json
        if isinstance(raw_channels, str):
            raw_channels = json.loads(raw_channels)
        channels = [ChannelCheckpointStatus.model_validate(c) for c in (raw_channels or [])]
        raw_usage = model.resource_usage_json
        if isinstance(raw_usage, str):
            raw_usage = json.loads(raw_usage)
        resource_usage = (
            CollectorResourceUsage.model_validate(raw_usage) if raw_usage is not None else None
        )
        return CollectorStatusResponse(
            collector_id=model.collector_id,
            host=model.host,
            status=effective_status,
            collector_version=model.collector_version,
            last_seen_utc=last_seen,
            lag_seconds=round(lag_seconds, 3),
            total_lag_events=model.total_lag_events,
            channels=channels,
            last_error=model.last_error,
            resource_usage=resource_usage,
            recent_notices=notices,
        )

    def record_heartbeat(self, heartbeat: CollectorHeartbeatRequest) -> CollectorStatusResponse:
        """Upsert collector heartbeat, channel checkpoints, and lag metrics."""
        seen_now = now_utc()
        total_lag = sum(c.lag_events or 0 for c in heartbeat.channels)
        channels_payload = [c.model_dump(mode="json") for c in heartbeat.channels]
        usage_payload = (
            heartbeat.resource_usage.model_dump(mode="json")
            if heartbeat.resource_usage is not None
            else None
        )

        with self.session_factory() as session:
            existing = session.execute(
                select(CollectorModel).where(CollectorModel.collector_id == heartbeat.collector_id)
            ).scalar_one_or_none()

            if existing is None:
                existing = CollectorModel(
                    collector_id=heartbeat.collector_id,
                    host=heartbeat.host,
                    status=heartbeat.status,
                    collector_version=heartbeat.collector_version,
                    last_seen_utc=seen_now,
                    channels_json=channels_payload,
                    total_lag_events=total_lag,
                    last_error=heartbeat.last_error,
                    resource_usage_json=usage_payload,
                )
                session.add(existing)
            else:
                existing.host = heartbeat.host
                existing.status = heartbeat.status
                existing.collector_version = heartbeat.collector_version
                existing.last_seen_utc = seen_now
                existing.channels_json = channels_payload
                existing.total_lag_events = total_lag
                existing.last_error = heartbeat.last_error
                if usage_payload is not None:
                    existing.resource_usage_json = usage_payload

            session.commit()
            session.refresh(existing)
            return self._build_collector_status(existing, [], offline_threshold_seconds=120)

    def record_checkpoint_reset(self, notice: CheckpointResetRequest) -> CollectorNotice:
        """Persist a collector checkpoint reset / log clear notice idempotently."""
        key = (
            f"{notice.collector_id}|{notice.channel.lower()}|"
            f"{notice.previous_checkpoint}|{notice.observed_record_id}|"
            f"{notice.noticed_at_utc.astimezone(UTC).isoformat()}"
        )
        notice_uid = f"ntc-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:24]}"
        received_now = now_utc()

        with self.session_factory() as session:
            existing = session.execute(
                select(CollectorNoticeModel).where(CollectorNoticeModel.notice_uid == notice_uid)
            ).scalar_one_or_none()

            if existing is None:
                existing = CollectorNoticeModel(
                    notice_uid=notice_uid,
                    collector_id=notice.collector_id,
                    host=notice.host,
                    channel=notice.channel,
                    notice_type="checkpoint_reset",
                    previous_checkpoint=notice.previous_checkpoint,
                    observed_record_id=notice.observed_record_id,
                    reason=notice.reason,
                    details=notice.details,
                    noticed_at_utc=notice.noticed_at_utc.astimezone(UTC),
                    received_at_utc=received_now,
                )
                session.add(existing)
                session.commit()
                session.refresh(existing)

            noticed_at = existing.noticed_at_utc
            if noticed_at.tzinfo is None:
                noticed_at = noticed_at.replace(tzinfo=UTC)
            received_at = existing.received_at_utc
            if received_at.tzinfo is None:
                received_at = received_at.replace(tzinfo=UTC)

            return CollectorNotice(
                notice_uid=existing.notice_uid,
                collector_id=existing.collector_id,
                host=existing.host,
                channel=existing.channel,
                notice_type=existing.notice_type,
                previous_checkpoint=existing.previous_checkpoint,
                observed_record_id=existing.observed_record_id,
                reason=existing.reason,
                details=existing.details,
                noticed_at_utc=noticed_at,
                received_at_utc=received_at,
            )

    def list_collectors(
        self, offline_threshold_seconds: int = 120
    ) -> list[CollectorStatusResponse]:
        """Return all registered collectors with computed lag and recent notices."""
        with self.session_factory() as session:
            collectors = (
                session.execute(
                    select(CollectorModel).order_by(CollectorModel.last_seen_utc.desc())
                )
                .scalars()
                .all()
            )
            results: list[CollectorStatusResponse] = []
            for c in collectors:
                notice_rows = (
                    session.execute(
                        select(CollectorNoticeModel)
                        .where(CollectorNoticeModel.collector_id == c.collector_id)
                        .order_by(CollectorNoticeModel.received_at_utc.desc())
                        .limit(10)
                    )
                    .scalars()
                    .all()
                )
                notices: list[CollectorNotice] = []
                for nr in notice_rows:
                    noticed_at = (
                        nr.noticed_at_utc
                        if nr.noticed_at_utc.tzinfo is not None
                        else nr.noticed_at_utc.replace(tzinfo=UTC)
                    )
                    received_at = (
                        nr.received_at_utc
                        if nr.received_at_utc.tzinfo is not None
                        else nr.received_at_utc.replace(tzinfo=UTC)
                    )
                    notices.append(
                        CollectorNotice(
                            notice_uid=nr.notice_uid,
                            collector_id=nr.collector_id,
                            host=nr.host,
                            channel=nr.channel,
                            notice_type=nr.notice_type,
                            previous_checkpoint=nr.previous_checkpoint,
                            observed_record_id=nr.observed_record_id,
                            reason=nr.reason,
                            details=nr.details,
                            noticed_at_utc=noticed_at,
                            received_at_utc=received_at,
                        )
                    )
                results.append(self._build_collector_status(c, notices, offline_threshold_seconds))
            return results
