"""Deterministic event UID and hashing utilities for SOC Prime.

Follows Section 6.2 and Rule 80:
sha256( lower(host) | lower(channel) | record_id | event_time_utc truncated to the second ),
prefix 'evt-', first 32 hex characters.
Only fields identical across sources are hashed.
"""

import hashlib
from datetime import datetime

from trace_soc.timeutil import truncate_to_second


def calculate_event_uid(
    host: str,
    channel: str,
    record_id: int,
    event_time_utc: datetime,
) -> str:
    """Calculate the deterministic event_uid according to Section 6.2.

    Formula:
    sha256(lower(host) | lower(channel) | record_id | event_time_utc truncated to the second)
    prefixed with 'evt-', first 32 hex characters of the digest.
    """
    time_sec = truncate_to_second(event_time_utc)
    raw_key = f"{host.lower()}|{channel.lower()}|{record_id}|{time_sec}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return f"evt-{digest[:32]}"


def calculate_raw_sha256(raw: str | bytes) -> str:
    """Calculate the SHA-256 hash of raw event payload."""
    if isinstance(raw, str):
        data = raw.encode("utf-8")
    elif isinstance(raw, bytes):
        data = raw
    else:
        raise TypeError(f"Raw event must be str or bytes, got {type(raw).__name__}")

    return hashlib.sha256(data).hexdigest()
