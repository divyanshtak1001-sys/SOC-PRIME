"""Tests for Sigma subset evaluation and Windows event correlation."""

from datetime import UTC, datetime, timedelta

from trace_soc.detect.engine import detect
from trace_soc.schema import NormalizedEvent


def event(
    record_id: int, event_id: int, data: dict[str, object], *, minutes_ago: int = 0
) -> NormalizedEvent:
    timestamp = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    return NormalizedEvent(
        event_uid="",
        event_time_utc=timestamp,
        original_timestamp=timestamp.isoformat(),
        source="collector",
        host="windows-test-host",
        channel="Security",
        provider="Microsoft-Windows-Security-Auditing",
        event_id=event_id,
        record_id=record_id,
        data=data,
        raw_sha256="",
        raw=f"<Event record='{record_id}'/>",
    )


def test_log_clear_sigma_rule_matches_real_event_shape() -> None:
    findings = detect([event(1, 1102, {})])
    assert [finding.rule_id for finding in findings] == ["socp-log-cleared"]
    assert findings[0].event_uids


def test_powershell_sigma_rule_supports_script_block_field() -> None:
    findings = detect(
        [event(2, 4104, {"script_block_text": "$x = [Convert]::FromBase64String('abcd')"})]
    )
    assert "socp-powershell-encoded" in {finding.rule_id for finding in findings}


def test_powershell_process_creation_rule_uses_real_security_event_id() -> None:
    item = event(3, 4688, {"command_line": "powershell.exe -EncodedCommand ZABvAG4AdAAtAHIAdQBuAA=="})
    assert "socp-powershell-encoded" in {finding.rule_id for finding in detect([item])}


def test_defender_detection_requires_defender_channel_and_provider() -> None:
    item = event(4, 1116, {"threat_name": "Example malware detection"}).model_copy(update={
        "channel": "Microsoft-Windows-Windows Defender/Operational",
        "provider": "Microsoft-Windows-Windows Defender",
    })
    assert "socp-defender-threat-detected" in {finding.rule_id for finding in detect([item])}
    wrong_channel = item.model_copy(update={"channel": "Application"})
    assert "socp-defender-threat-detected" not in {finding.rule_id for finding in detect([wrong_channel])}


def test_audit_policy_change_is_detected_from_security_channel() -> None:
    assert "socp-audit-policy-changed" in {
        finding.rule_id for finding in detect([event(5, 4719, {})])
    }


def test_five_failed_logons_correlate_by_host_and_target_user() -> None:
    events = [
        event(index, 4625, {"target_user_name": "analyst"}, minutes_ago=1) for index in range(1, 6)
    ]
    findings = detect(events)
    correlated = [
        finding for finding in findings if finding.rule_id == "socp-correlation-auth-failures"
    ]
    assert len(correlated) == 1
    assert len(correlated[0].event_uids) == 5


def test_powershell_and_persistence_events_form_attack_chain() -> None:
    findings = detect(
        [
            event(
                1,
                4104,
                {"script_block_text": "Invoke-WebRequest https://example.test"},
                minutes_ago=3,
            ),
            event(2, 4698, {"task_name": "\\Updater"}, minutes_ago=2),
        ]
    )
    assert "socp-correlation-powershell-persistence" in {finding.rule_id for finding in findings}


def test_repeated_logon_failures_followed_by_success_correlate_by_account() -> None:
    timestamp = datetime.now(UTC)
    events = [
        NormalizedEvent(
            event_uid="",
            event_time_utc=timestamp - timedelta(minutes=4 - index),
            original_timestamp=(timestamp - timedelta(minutes=4 - index)).isoformat(),
            source="collector",
            host="windows-test-host",
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            event_id=4625,
            record_id=index,
            data={"target_user_name": "analyst"},
            raw_sha256="",
            raw=f"<Failure record='{index}'/>",
        )
        for index in range(1, 4)
    ]
    events.append(
        NormalizedEvent(
            event_uid="",
            event_time_utc=timestamp,
            original_timestamp=timestamp.isoformat(),
            source="collector",
            host="windows-test-host",
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            event_id=4624,
            record_id=4,
            data={"target_user_name": "analyst"},
            raw_sha256="",
            raw="<Success record='4'/>",
        )
    )
    findings = detect(events)
    correlated = [
        finding
        for finding in findings
        if finding.rule_id == "socp-correlation-failures-followed-by-success"
    ]
    assert len(correlated) == 1
    assert set(correlated[0].event_uids) == {event.event_uid for event in events}
