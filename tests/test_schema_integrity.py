"""Tests for normalized event schema, data integrity, UID calculation, and time handling."""

import hashlib
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from trace_soc.schema import NormalizedEvent, canonicalize_data
from trace_soc.timeutil import format_utc_ms, parse_iso_utc
from trace_soc.uid import calculate_event_uid, calculate_raw_sha256


def test_deterministic_event_uid_formula() -> None:
    """Verify event_uid calculation strictly matches Section 6.2 specification."""
    host = "WIN11-LAB-VM"
    channel = "Security"
    record_id = 998811
    dt_str = "2026-11-30T10:15:30.456Z"
    dt = parse_iso_utc(dt_str)

    # Expected formula: sha256(lower(host) | lower(channel) | record_id | event_time_utc truncated to the second)
    expected_sec = "2026-11-30T10:15:30Z"
    expected_key = f"win11-lab-vm|security|998811|{expected_sec}"
    expected_hash = hashlib.sha256(expected_key.encode("utf-8")).hexdigest()
    expected_uid = f"evt-{expected_hash[:32]}"

    calculated_uid = calculate_event_uid(host, channel, record_id, dt)
    assert calculated_uid == expected_uid
    assert calculated_uid.startswith("evt-")
    assert len(calculated_uid) == 36  # "evt-" (4) + 32 hex chars


def test_raw_sha256_calculation() -> None:
    """Verify raw_sha256 computation matches standard SHA-256."""
    raw_xml = "<Event><System><EventID>4624</EventID></System></Event>"
    expected_hash = hashlib.sha256(raw_xml.encode("utf-8")).hexdigest()

    assert calculate_raw_sha256(raw_xml) == expected_hash


def test_time_parsing_requires_timezone() -> None:
    """Verify Rule R6: reject timestamps that have no timezone."""
    # Invalid timezone-naive timestamps
    with pytest.raises(ValueError, match="lacks an explicit timezone"):
        parse_iso_utc("2026-11-30T10:15:30")

    with pytest.raises(ValueError, match="lacks an explicit timezone"):
        parse_iso_utc("2026-11-30 10:15:30.123")

    # Valid timezone-aware timestamps
    dt_utc = parse_iso_utc("2026-11-30T10:15:30Z")
    assert dt_utc.tzinfo == UTC
    assert dt_utc.hour == 10

    # Valid with non-zero offset converts to UTC
    dt_offset = parse_iso_utc("2026-11-30T15:45:30+05:30")
    assert dt_offset.tzinfo == UTC
    assert dt_offset.hour == 10
    assert dt_offset.minute == 15


def test_format_utc_ms() -> None:
    """Verify format_utc_ms produces millisecond precision with 'Z'."""
    dt = datetime(2026, 11, 30, 10, 15, 30, 123456, tzinfo=UTC)
    formatted = format_utc_ms(dt)
    assert formatted == "2026-11-30T10:15:30.123Z"


def test_canonicalize_data_keys() -> None:
    """Verify PascalCase, camelCase, and acronym keys are converted to snake_case."""
    raw_data = {
        "ParentImage": "C:\\Windows\\explorer.exe",
        "parentImage": "C:\\Windows\\explorer.exe",
        "CommandLine": "powershell.exe -enc AAAA",
        "TargetUserName": "analyst",
        "ProcessGUID": "{12345678-1234-1234-1234-123456789012}",
        "EventID": 1,
        "TargetUserSID": "S-1-5-21-1001",
        "SourceIP": "10.0.0.5",
        "nestedObject": {
            "SubKey": "value",
            "DeepNestedKey": 123,
        },
    }
    canonical = canonicalize_data(raw_data)
    assert canonical["parent_image"] == "C:\\Windows\\explorer.exe"
    assert canonical["command_line"] == "powershell.exe -enc AAAA"
    assert canonical["target_user_name"] == "analyst"
    assert canonical["process_guid"] == "{12345678-1234-1234-1234-123456789012}"
    assert canonical["event_id"] == 1
    assert canonical["target_user_sid"] == "S-1-5-21-1001"
    assert canonical["source_ip"] == "10.0.0.5"
    assert canonical["nested_object"]["sub_key"] == "value"
    assert canonical["nested_object"]["deep_nested_key"] == 123


def test_normalized_event_model_auto_computation() -> None:
    """Verify NormalizedEvent computes event_uid and raw_sha256 if not pre-populated."""
    raw_xml = "<Event><System><EventID>1</EventID></System></Event>"
    event = NormalizedEvent(
        event_uid="",  # Will be auto-computed
        event_time_utc="2026-11-30T12:00:00Z",  # type: ignore[arg-type]
        original_timestamp="2026-11-30T12:00:00.0000000Z",
        source="collector",
        host="WIN11-VM",
        channel="Microsoft-Windows-Sysmon/Operational",
        provider="Microsoft-Windows-Sysmon",
        event_id=1,
        record_id=101,
        data={"Image": "C:\\Windows\\System32\\cmd.exe"},
        raw_sha256="",  # Will be auto-computed
        raw=raw_xml,
    )

    assert event.host == "win11-vm"  # lowercased
    assert event.raw_sha256 == calculate_raw_sha256(raw_xml)
    assert event.event_uid.startswith("evt-")
    assert event.data["image"] == "C:\\Windows\\System32\\cmd.exe"
    assert event.logon_type is None
    assert event.sid is None


def test_normalized_event_raw_hash_mismatch_rejected() -> None:
    """Verify validation error when provided raw_sha256 does not match raw payload."""
    with pytest.raises(ValidationError, match="raw_sha256 mismatch"):
        NormalizedEvent(
            event_uid="",
            event_time_utc="2026-11-30T12:00:00Z",  # type: ignore[arg-type]
            original_timestamp="2026-11-30T12:00:00Z",
            source="collector",
            host="win11-vm",
            channel="Security",
            event_id=4624,
            record_id=200,
            data={},
            raw_sha256="0000000000000000000000000000000000000000000000000000000000000000",
            raw="<real_raw_content/>",
        )


def test_normalized_event_uid_mismatch_rejected() -> None:
    """Verify validation error when provided event_uid contradicts the deterministic formula."""
    with pytest.raises(ValidationError, match="event_uid mismatch"):
        NormalizedEvent(
            event_uid="evt-arbitraryfakenonmatchinghash0000",
            event_time_utc="2026-11-30T12:00:00Z",  # type: ignore[arg-type]
            original_timestamp="2026-11-30T12:00:00Z",
            source="collector",
            host="win11-vm",
            channel="Security",
            event_id=4624,
            record_id=200,
            data={},
            raw_sha256="",
            raw="<raw/>",
        )
