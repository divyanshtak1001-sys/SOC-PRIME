"""Time handling utilities for SOC Prime.

Follows Section 6.1 and Rule R6:
- Event time comes from the event itself (SystemTime), never from ingestion or transport time.
- Stored in UTC.
- Millisecond precision, ISO 8601 with trailing 'Z'.
- Never guess a timezone; reject timestamps without a timezone.
"""

import re
from datetime import UTC, datetime

# ISO 8601 regex verifying explicit timezone (Z or +/-HH:MM)
_TIMEZONE_RE = re.compile(r"(Z|[+-]\d{2}:?\d{2})$", re.IGNORECASE)
_FRAC_SECONDS_RE = re.compile(r"\.(\d+)(?=(Z|[+-]\d{2}:?\d{2})$)", re.IGNORECASE)


def parse_iso_utc(ts_str: str) -> datetime:
    """Parse an ISO 8601 timestamp string into a timezone-aware UTC datetime.

    Rejects timestamps without explicit timezone information.
    Truncates sub-microsecond precision (>6 fractional digits, common in Windows 7-digit
    SystemTime ticks) cleanly while callers preserve original_timestamp verbatim.
    Converts any timezone offset to UTC.
    """
    if not isinstance(ts_str, str):
        raise TypeError(f"Timestamp must be a string, got {type(ts_str).__name__}")

    stripped = ts_str.strip()
    if not stripped:
        raise ValueError("Timestamp string cannot be empty")

    if not _TIMEZONE_RE.search(stripped):
        raise ValueError(
            f"Timestamp '{ts_str}' lacks an explicit timezone. "
            "Timezones must never be guessed; provide explicit UTC or offset."
        )

    # Truncate >6 fractional digits (e.g., Windows 100ns FILETIME 7 digits) for Python 3.11 compatibility
    normalized = _FRAC_SECONDS_RE.sub(lambda m: f".{m.group(1)[:6]}", stripped)

    # Standardize 'Z' to '+00:00' for Python's fromisoformat
    if normalized.endswith("Z") or normalized.endswith("z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(normalized)
    except Exception as exc:
        raise ValueError(f"Invalid ISO 8601 timestamp '{ts_str}': {exc}") from exc

    if dt.tzinfo is None:
        raise ValueError(f"Timestamp '{ts_str}' has no timezone after parsing")

    # Convert to UTC
    return dt.astimezone(UTC)


def format_utc_ms(dt: datetime) -> str:
    """Format a datetime as UTC ISO 8601 string with millisecond precision and 'Z'.

    Example: '2026-11-30T10:20:30.123Z'
    """
    if dt.tzinfo is None:
        raise ValueError("Cannot format timezone-naive datetime as UTC")

    utc_dt = dt.astimezone(UTC)
    ms = int(utc_dt.microsecond / 1000)
    return f"{utc_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def truncate_to_second(dt: datetime) -> str:
    """Truncate UTC datetime to second for deterministic event_uid calculation.

    Example: '2026-11-30T10:20:30Z'
    """
    if dt.tzinfo is None:
        raise ValueError("Cannot truncate timezone-naive datetime")

    utc_dt = dt.astimezone(UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc() -> datetime:
    """Return the current time in UTC with explicit timezone."""
    return datetime.now(UTC)
