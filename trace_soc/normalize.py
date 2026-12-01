"""Shared Windows Event XML and optional Wazuh JSON normalizer for SOC Prime.

Uses defusedxml exclusively for all XML parsing to block XXE and entity-expansion attacks.
Both Live Collector mode and Upload mode share this exact normalization engine.
"""

from typing import Any, Literal
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from trace_soc.schema import NormalizedEvent, canonicalize_data, to_snake_case
from trace_soc.timeutil import parse_iso_utc
from trace_soc.uid import calculate_raw_sha256


class NormalizationError(ValueError):
    """Structured error raised when an event payload cannot be normalized cleanly."""

    def __init__(self, error_code: str, message: str) -> None:
        self.error_code = error_code
        super().__init__(f"{error_code}: {message}")


def _local_name(tag: str) -> str:
    """Strip XML namespace URI prefix from a tag name."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child(parent: Element, name: str) -> Element | None:
    """Find first direct child element matching local tag name (namespace-agnostic)."""
    for child in parent:
        if _local_name(child.tag) == name:
            return child
    return None


def _extract_user_data(user_data_elem: Element) -> dict[str, Any]:
    """Recursively extract leaf/nested key-values from Windows <UserData> blocks."""
    extracted: dict[str, Any] = {}
    for child in user_data_elem:
        key = to_snake_case(_local_name(child.tag))
        sub_children = list(child)
        if sub_children:
            nested = _extract_user_data(child)
            if isinstance(extracted.get(key), dict):
                extracted[key].update(nested)
            else:
                extracted[key] = nested
            # Also flatten inner leaf keys for common schemas (e.g. LogFileCleared -> subject_user_name)
            for nk, nv in nested.items():
                if not isinstance(nv, dict) and nk not in extracted:
                    extracted[nk] = nv
        else:
            extracted[key] = (child.text or "").strip()
    return extracted


def _extract_event_data(root: Element) -> dict[str, Any]:
    """Extract and canonicalize <EventData> and <UserData> elements into snake_case dict."""
    raw_fields: dict[str, Any] = {}

    event_data = _find_child(root, "EventData")
    if event_data is not None:
        unnamed_idx = 0
        for child in event_data:
            tag = _local_name(child.tag)
            if tag == "Data":
                field_name = child.attrib.get("Name")
                val = child.text if child.text is not None else ""
                if field_name:
                    raw_fields[field_name] = val
                else:
                    raw_fields[f"data_{unnamed_idx}"] = val
                    unnamed_idx += 1
            elif tag == "Binary" and child.text:
                raw_fields["binary"] = child.text.strip()
            elif child.text is not None:
                raw_fields[tag] = child.text

    user_data = _find_child(root, "UserData")
    if user_data is not None:
        for k, v in _extract_user_data(user_data).items():
            if k not in raw_fields:
                raw_fields[k] = v

    return canonicalize_data(raw_fields)


def _extract_sid(system_elem: Element, canonical_data: dict[str, Any]) -> str | None:
    """Extract SID if explicitly present in <Security UserID='...'> or canonical fields.

    Never guesses a missing SID.
    """
    sec = _find_child(system_elem, "Security")
    if sec is not None:
        user_id = sec.attrib.get("UserID", "").strip()
        if user_id.startswith("S-1-"):
            return user_id

    for key in ("target_user_sid", "subject_user_sid", "user_sid", "sid"):
        val = canonical_data.get(key)
        if isinstance(val, str) and val.strip().startswith("S-1-"):
            return val.strip()

    return None


def _extract_logon_type(canonical_data: dict[str, Any]) -> int | None:
    """Extract integer logon_type when explicitly present in canonical data."""
    raw_lt = canonical_data.get("logon_type")
    if raw_lt is None or raw_lt == "":
        return None
    try:
        return int(str(raw_lt).strip())
    except ValueError:
        return None


def _detect_truncation(root: Element, canonical_data: dict[str, Any]) -> bool:
    """Inspect known Windows XML markers for event truncation indicators.

    Note: Sysmon/collector truncation limits on live Windows 10/11 VMs remain UNVERIFIED
    until empirical lab testing; this conservatively checks explicit indicators only.
    """
    if canonical_data.get("truncated") in (True, "true", "True", "1"):
        return True
    rendering_info = _find_child(root, "RenderingInfo")
    if rendering_info is not None:
        msg = _find_child(rendering_info, "Message")
        if msg is not None and msg.text and "[truncated]" in msg.text.lower():
            return True
    return False


def normalize_evtx_xml(
    raw_xml: str,
    source: Literal["collector", "upload", "wazuh"] = "collector",
    expected_channel: str | None = None,
    expected_record_id: int | None = None,
    ingest_batch_id: str | None = None,
) -> NormalizedEvent:
    """Parse unmodified Windows Event XML using defusedxml and return NormalizedEvent.

    Raises NormalizationError on malformed XML, entity expansion, missing required System
    fields, missing timezone, or envelope channel/record_id mismatch.
    """
    if not isinstance(raw_xml, str) or not raw_xml.strip():
        raise NormalizationError("empty_xml", "Raw XML payload is empty")

    try:
        root = DefusedET.fromstring(raw_xml)
    except DefusedXmlException as exc:
        raise NormalizationError(
            "unsafe_xml", f"Blocked unsafe XML construct: {type(exc).__name__}"
        ) from exc
    except Exception as exc:
        raise NormalizationError("xml_parse_error", f"Malformed XML: {exc}") from exc

    if _local_name(root.tag) != "Event":
        raise NormalizationError(
            "invalid_root_tag", f"Expected <Event> root element, got <{_local_name(root.tag)}>"
        )

    system = _find_child(root, "System")
    if system is None:
        raise NormalizationError("missing_system_node", "Missing <System> element in Event XML")

    # Extract mandatory <System> fields
    provider_elem = _find_child(system, "Provider")
    provider = provider_elem.attrib.get("Name") if provider_elem is not None else None

    event_id_elem = _find_child(system, "EventID")
    if event_id_elem is None or not (event_id_elem.text or "").strip():
        raise NormalizationError("missing_event_id", "Missing <EventID> in <System>")
    try:
        event_id = int((event_id_elem.text or "").strip())
    except ValueError as exc:
        raise NormalizationError("invalid_event_id", "Non-integer <EventID>") from exc

    record_id_elem = _find_child(system, "EventRecordID")
    if record_id_elem is None or not (record_id_elem.text or "").strip():
        raise NormalizationError("missing_record_id", "Missing <EventRecordID> in <System>")
    try:
        record_id = int((record_id_elem.text or "").strip())
    except ValueError as exc:
        raise NormalizationError("invalid_record_id", "Non-integer <EventRecordID>") from exc

    channel_elem = _find_child(system, "Channel")
    channel = (channel_elem.text or "").strip() if channel_elem is not None else ""
    if not channel:
        raise NormalizationError("missing_channel", "Missing <Channel> in <System>")

    computer_elem = _find_child(system, "Computer")
    computer = (computer_elem.text or "").strip() if computer_elem is not None else ""
    if not computer:
        raise NormalizationError("missing_computer", "Missing <Computer> in <System>")

    time_elem = _find_child(system, "TimeCreated")
    system_time = time_elem.attrib.get("SystemTime", "").strip() if time_elem is not None else ""
    if not system_time:
        raise NormalizationError(
            "missing_timestamp", "Missing SystemTime attribute on <TimeCreated>"
        )

    try:
        event_time_utc = parse_iso_utc(system_time)
    except Exception as exc:
        raise NormalizationError("invalid_timestamp", str(exc)) from exc

    # Verify envelope hints against actual XML <System> values
    if expected_channel is not None and channel.lower() != expected_channel.strip().lower():
        raise NormalizationError(
            "envelope_mismatch",
            f"Envelope channel '{expected_channel}' does not match XML Channel '{channel}'",
        )
    if expected_record_id is not None and record_id != expected_record_id:
        raise NormalizationError(
            "envelope_mismatch",
            f"Envelope record_id {expected_record_id} does not match XML EventRecordID {record_id}",
        )

    canonical_data = _extract_event_data(root)
    sid = _extract_sid(system, canonical_data)
    logon_type = _extract_logon_type(canonical_data)
    truncated = _detect_truncation(root, canonical_data)
    raw_sha256 = calculate_raw_sha256(raw_xml)

    try:
        return NormalizedEvent(
            event_uid="",
            event_time_utc=event_time_utc,
            original_timestamp=system_time,
            source=source,
            host=computer,
            channel=channel,
            provider=provider,
            event_id=event_id,
            record_id=record_id,
            data=canonical_data,
            raw_sha256=raw_sha256,
            truncated=truncated,
            raw=raw_xml,
            logon_type=logon_type,
            sid=sid,
            ingest_batch_id=ingest_batch_id,
        )
    except Exception as exc:
        raise NormalizationError("validation_error", str(exc)) from exc


def normalize_wazuh(raw_doc: dict[str, Any], raw_json: str) -> NormalizedEvent:
    """Optional future adapter for Wazuh alert/archive JSON (not required in V1).

    Retained per SOC_PRIME_BUILD_SPEC.md Section 3 & Section 17.
    Expects explicit timezone on timestamp and preserves raw JSON text + SHA-256.
    """
    win = raw_doc.get("data", {}).get("win", {})
    system = win.get("system", {})
    eventdata = win.get("eventdata", {})

    system_time = str(system.get("systemTime") or raw_doc.get("timestamp") or "").strip()
    if not system_time:
        raise NormalizationError("missing_timestamp", "Wazuh record lacks timestamp/systemTime")

    try:
        event_time_utc = parse_iso_utc(system_time)
    except Exception as exc:
        raise NormalizationError("invalid_timestamp", str(exc)) from exc

    host = str(system.get("computer") or raw_doc.get("agent", {}).get("name") or "").strip()
    channel = str(system.get("channel") or "").strip()
    provider = system.get("providerName")

    try:
        event_id = int(system.get("eventID"))
        record_id = int(system.get("eventRecordID"))
    except (TypeError, ValueError) as exc:
        raise NormalizationError(
            "invalid_system_ids", "Wazuh record missing integer eventID or eventRecordID"
        ) from exc

    if not host or not channel:
        raise NormalizationError("missing_required_field", "Wazuh record missing host or channel")

    canonical_data = canonicalize_data(eventdata if isinstance(eventdata, dict) else {})
    sid = None
    for key in ("target_user_sid", "subject_user_sid", "user_sid"):
        v = canonical_data.get(key)
        if isinstance(v, str) and v.startswith("S-1-"):
            sid = v
            break

    return NormalizedEvent(
        event_uid="",
        event_time_utc=event_time_utc,
        original_timestamp=system_time,
        source="wazuh",
        host=host,
        channel=channel,
        provider=str(provider) if provider else None,
        event_id=event_id,
        record_id=record_id,
        data=canonical_data,
        raw_sha256=calculate_raw_sha256(raw_json),
        truncated=False,
        raw=raw_json,
        logon_type=_extract_logon_type(canonical_data),
        sid=sid,
    )
