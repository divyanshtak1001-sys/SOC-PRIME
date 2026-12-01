"""SOC Prime core library (trace_soc namespace retained for POC compatibility)."""

from trace_soc.normalize import NormalizationError, normalize_evtx_xml, normalize_wazuh
from trace_soc.schema import EventFilter, NormalizedEvent
from trace_soc.store.base import EventStore
from trace_soc.store.sqlite import SqliteEventStore
from trace_soc.timeutil import format_utc_ms, now_utc, parse_iso_utc
from trace_soc.uid import calculate_event_uid, calculate_raw_sha256

__version__ = "0.1.0"

__all__ = [
    "NormalizedEvent",
    "EventFilter",
    "NormalizationError",
    "normalize_evtx_xml",
    "normalize_wazuh",
    "EventStore",
    "SqliteEventStore",
    "parse_iso_utc",
    "format_utc_ms",
    "now_utc",
    "calculate_event_uid",
    "calculate_raw_sha256",
]
