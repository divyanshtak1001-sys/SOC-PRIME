"""Tests for SqliteEventStore implementation, WAL mode, migrations, and query operations."""

import tempfile
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from trace_soc.schema import EventFilter, NormalizedEvent
from trace_soc.store.migrations import run_migrations_to_head
from trace_soc.store.sqlite import SqliteEventStore


def make_event(
    record_id: int,
    event_time: datetime,
    host: str = "win11-lab-vm",
    channel: str = "Security",
    event_id: int = 4624,
    sid: str | None = "S-1-5-21-12345-1001",
) -> NormalizedEvent:
    """Helper to create a valid NormalizedEvent."""
    raw_content = f"<Event record='{record_id}'><Time>{event_time.isoformat()}</Time></Event>"
    return NormalizedEvent(
        event_uid="",
        event_time_utc=event_time,
        original_timestamp=event_time.isoformat(),
        source="collector",
        host=host,
        channel=channel,
        provider="Microsoft-Windows-Security-Auditing",
        event_id=event_id,
        record_id=record_id,
        data={"TargetUserName": f"user_{record_id}", "ProcessId": 1000 + record_id},
        raw_sha256="",
        raw=raw_content,
        sid=sid,
    )


@pytest.fixture
def temp_db_path() -> Generator[str, None, None]:
    """Provide a temporary SQLite database file path."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        path = f.name
    yield path
    # Cleanup
    p = Path(path)
    if p.exists():
        p.unlink()
    wal = Path(f"{path}-wal")
    if wal.exists():
        wal.unlink()
    shm = Path(f"{path}-shm")
    if shm.exists():
        shm.unlink()


def test_sqlite_wal_mode_verified(temp_db_path: str) -> None:
    """Verify that SqliteEventStore enforces and operates in SQLite WAL mode."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        assert store.verify_wal_mode() is True
    finally:
        store.close()


def test_idempotent_event_insertion(temp_db_path: str) -> None:
    """Verify single event insertion is idempotent and returns False on duplicates."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        event = make_event(100, datetime(2026, 11, 30, 10, 0, 0, tzinfo=UTC))

        # First insertion: succeeds
        assert store.add(event) is True
        assert store.count() == 1

        # Second insertion: returns False, creates zero duplicate rows
        assert store.add(event) is False
        assert store.count() == 1

        # Retrieve and verify event fields
        retrieved = store.get(event.event_uid)
        assert retrieved is not None
        assert retrieved.event_uid == event.event_uid
        assert retrieved.record_id == 100
        assert retrieved.data["target_user_name"] == "user_100"
    finally:
        store.close()


def test_add_batch_with_duplicates(temp_db_path: str) -> None:
    """Verify add_batch correctly tracks accepted vs duplicates in a transaction."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        base_time = datetime(2026, 11, 30, 10, 0, 0, tzinfo=UTC)
        events = [
            make_event(1, base_time),
            make_event(2, base_time + timedelta(seconds=1)),
            make_event(3, base_time + timedelta(seconds=2)),
        ]

        # Initial batch insert
        accepted, duplicates = store.add_batch(events)
        assert accepted == 3
        assert duplicates == 0
        assert store.count() == 3

        # Re-submitting the exact same batch: zero duplicates created
        accepted2, duplicates2 = store.add_batch(events)
        assert accepted2 == 0
        assert duplicates2 == 3
        assert store.count() == 3

        # Mixed batch: 2 existing + 2 new
        mixed = [
            events[0],
            events[1],
            make_event(4, base_time + timedelta(seconds=3)),
            make_event(5, base_time + timedelta(seconds=4)),
        ]
        accepted3, duplicates3 = store.add_batch(mixed)
        assert accepted3 == 2
        assert duplicates3 == 2
        assert store.count() == 5
    finally:
        store.close()


def test_search_and_cursor_pagination(temp_db_path: str) -> None:
    """Verify search filtering and deterministic cursor pagination."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        base_time = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
        total_events = 25
        events = [make_event(i, base_time + timedelta(seconds=i)) for i in range(total_events)]
        store.add_batch(events)
        assert store.count() == total_events

        # Page 1 (limit 10)
        p1_events, cursor_1 = store.search(EventFilter(), limit=10)
        assert len(p1_events) == 10
        assert cursor_1 is not None

        # Page 2 (limit 10)
        p2_events, cursor_2 = store.search(EventFilter(), cursor=cursor_1, limit=10)
        assert len(p2_events) == 10
        assert cursor_2 is not None

        # Page 3 (limit 10, remaining 5)
        p3_events, cursor_3 = store.search(EventFilter(), cursor=cursor_2, limit=10)
        assert len(p3_events) == 5
        assert cursor_3 is None

        # Ensure all 25 events were returned without duplication
        all_uids = [e.event_uid for e in p1_events + p2_events + p3_events]
        assert len(all_uids) == 25
        assert len(set(all_uids)) == 25
    finally:
        store.close()


def test_search_filtering(temp_db_path: str) -> None:
    """Verify filtering by host, channel, event_id, sid, and time range."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        t0 = datetime(2026, 11, 30, 8, 0, 0, tzinfo=UTC)
        e1 = make_event(1, t0, host="host-a", channel="Security", event_id=4624, sid="S-1-1")
        e2 = make_event(
            2,
            t0 + timedelta(minutes=10),
            host="host-b",
            channel="Security",
            event_id=4625,
            sid="S-1-2",
        )
        e3 = make_event(
            3, t0 + timedelta(minutes=20), host="host-a", channel="System", event_id=7045, sid=None
        )
        store.add_batch([e1, e2, e3])

        # Filter by host
        res_host, _ = store.search(EventFilter(host="host-a"))
        assert len(res_host) == 2

        # Filter by event_id
        res_eid, _ = store.search(EventFilter(event_id=4625))
        assert len(res_eid) == 1
        assert res_eid[0].record_id == 2

        # Filter by SID
        res_sid, _ = store.search(EventFilter(sid="S-1-1"))
        assert len(res_sid) == 1
        assert res_sid[0].record_id == 1

        # Filter by time range
        res_time, _ = store.search(
            EventFilter(
                start_time=t0 + timedelta(minutes=5),
                end_time=t0 + timedelta(minutes=15),
            )
        )
        assert len(res_time) == 1
        assert res_time[0].record_id == 2
    finally:
        store.close()


def test_iter_time_range_streaming(temp_db_path: str) -> None:
    """Verify iter_time_range streams events in chronological order."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        t0 = datetime(2026, 11, 30, 9, 0, 0, tzinfo=UTC)
        events = [make_event(i, t0 + timedelta(minutes=i)) for i in range(10)]
        store.add_batch(events)

        streamed = list(
            store.iter_time_range(
                start=t0 + timedelta(minutes=2),
                end=t0 + timedelta(minutes=7),
                batch_size=3,
            )
        )
        assert len(streamed) == 6
        assert [e.record_id for e in streamed] == [2, 3, 4, 5, 6, 7]
    finally:
        store.close()


def test_alembic_migrations_execute_successfully(temp_db_path: str) -> None:
    """Verify that Alembic migrations run cleanly to head on a fresh SQLite database."""
    db_url = f"sqlite:///{temp_db_path}"
    run_migrations_to_head(db_url)

    # Now open store pointing to migrated database without creating tables manually
    store = SqliteEventStore(db_url=db_url, create_tables_if_missing=False)
    try:
        assert store.verify_wal_mode() is True
        event = make_event(555, datetime(2026, 11, 30, 11, 0, 0, tzinfo=UTC))
        assert store.add(event) is True
        assert store.get(event.event_uid) is not None
    finally:
        store.close()


def test_transaction_integrity_rollback_on_failure(
    temp_db_path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify add_batch rolls back cleanly on unexpected DB commit failure."""
    store = SqliteEventStore(db_url=f"sqlite:///{temp_db_path}")
    try:
        t0 = datetime(2026, 11, 30, 13, 0, 0, tzinfo=UTC)
        initial = make_event(1, t0)
        assert store.add(initial) is True
        assert store.count() == 1

        batch = [
            make_event(2, t0 + timedelta(seconds=1)),
            make_event(3, t0 + timedelta(seconds=2)),
        ]

        # Simulate a non-IntegrityError commit failure during batch transaction
        def failing_commit(_self: object) -> None:
            raise RuntimeError("Simulated disk I/O error")

        from sqlalchemy.orm import Session

        monkeypatch.setattr(Session, "commit", failing_commit)

        with pytest.raises(RuntimeError, match="Simulated disk I/O error"):
            store.add_batch(batch)

        # Verify rollback: neither event 2 nor 3 was persisted
        monkeypatch.undo()
        assert store.count() == 1
        assert store.get(batch[0].event_uid) is None
        assert store.get(batch[1].event_uid) is None
    finally:
        store.close()
