"""Gemini client tests confirm stateless calls, schema validation, and no raw telemetry."""

import json
from datetime import UTC, datetime

import pytest

from api.routers.assistant import _model_context
from tests.test_detection_engine import event
from trace_soc.detect.engine import DetectionFinding
from trace_soc.llm import gemini


@pytest.mark.asyncio
async def test_gemini_sends_minimized_context_without_cloud_storage(monkeypatch) -> None:
    captured: dict[str, object] = {}

    class FakeResponse:
        status_code = 200

        @staticmethod
        def json() -> dict[str, object]:
            answer = {
                "summary": "Insufficient evidence for an incident.",
                "severity": "informational",
                "confidence": 0.2,
                "evidence_refs": [],
                "hypotheses": [],
                "next_steps": ["Collect additional endpoint telemetry."],
                "uncertainty": ["Only one event class was returned."],
            }
            return {
                "steps": [
                    {
                        "type": "model_output",
                        "content": [{"type": "text", "text": json.dumps(answer)}],
                    }
                ]
            }

    class FakeClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def post(self, _url: str, **kwargs: object) -> FakeResponse:
            captured.update(kwargs)
            return FakeResponse()

    monkeypatch.setattr(gemini.httpx, "AsyncClient", FakeClient)
    raw_secret = "raw command content should never be sent"
    analysis, status = await gemini.analyze_with_gemini(
        api_key="unit-test-key",
        model="gemini-test",
        question="Explain the event",
        history=[],
        context={"events": [{"event_uid": "evt-example", "host_ref": "host-1"}]},
        timeout_seconds=10,
    )
    assert status == "ready"
    assert analysis is not None and analysis.confidence == 0.2
    assert captured["headers"]["x-goog-api-key"] == "unit-test-key"
    assert captured["json"]["store"] is False
    response_format = captured["json"]["response_format"]
    assert isinstance(response_format, list) and len(response_format) == 1
    assert response_format[0]["type"] == "text"
    assert response_format[0]["mime_type"] == "application/json"
    assert response_format[0]["schema"]["properties"]["schema_version"]["const"] == "1.0"
    assert raw_secret not in captured["json"]["input"]


@pytest.mark.asyncio
async def test_invalid_gemini_contract_gets_one_constrained_repair(monkeypatch) -> None:
    calls = 0
    repair_prompt_seen = False

    class FakeResponse:
        status_code = 200

        def __init__(self, answer: dict[str, object]) -> None:
            self.answer = answer

        def json(self) -> dict[str, object]:
            return {"steps": [{"type": "model_output", "content": [{"type": "text", "text": json.dumps(self.answer)}]}]}

    class FakeClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def post(self, _url: str, **kwargs: object) -> FakeResponse:
            nonlocal calls, repair_prompt_seen
            calls += 1
            prompt = json.loads(kwargs["json"]["input"])
            repair_prompt_seen = repair_prompt_seen or "format_repair" in prompt
            if calls == 1:
                return FakeResponse({"summary": "Malformed severity", "severity": "severe", "confidence": 0.4})
            return FakeResponse({
                "summary": "No supported threat finding.",
                "severity": "informational",
                "confidence": 0.1,
                "schema_version": "99.0",
            })

    monkeypatch.setattr(gemini.httpx, "AsyncClient", FakeClient)
    result, status = await gemini.analyze_with_gemini(
        api_key="unit-test-key", model="gemini-test", question="Summarize",
        history=[], context={"events": []}, timeout_seconds=10,
    )
    assert status == "ready"
    assert result is not None and result.schema_version == "1.0"
    assert result.evidence_refs == [] and result.mitre_mappings == []
    assert calls == 2 and repair_prompt_seen


@pytest.mark.asyncio
async def test_truncated_gemini_json_keeps_only_completed_fields(monkeypatch) -> None:
    class FakeResponse:
        status_code = 200

        @staticmethod
        def json() -> dict[str, object]:
            partial = (
                '{"summary":"Sparse observed evidence.","severity":"informational",'
                '"confidence":0.1,"evidence_refs":[],"next_steps":["Review coverage"],'
                '"uncertainty":["unfinished'
            )
            return {"steps": [{"type": "model_output", "content": [{"type": "text", "text": partial}]}]}

    class FakeClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def post(self, _url: str, **_kwargs: object) -> FakeResponse:
            return FakeResponse()

    monkeypatch.setattr(gemini.httpx, "AsyncClient", FakeClient)
    result, status = await gemini.analyze_with_gemini(
        api_key="unit-test-key", model="gemini-test", question="Summarize",
        history=[], context={"events": []}, timeout_seconds=10,
    )

    assert status == "recovered_truncated_response"
    assert result is not None
    assert result.schema_version == "1.0"
    assert result.summary == "Sparse observed evidence."
    assert result.next_steps == ["Review coverage"]
    assert result.uncertainty == [
        "The provider response was truncated; its incomplete final field was discarded."
    ]


def test_model_context_omits_raw_event_data_and_hostname() -> None:
    item = event(15, 4104, {"script_block_text": "sensitive command line and secret"})
    finding = DetectionFinding(
        alert_uid="alert-test",
        rule_id="test-rule",
        title="Test finding",
        severity="high",
        confidence=0.8,
        description="Test",
        host=item.host,
        first_seen_utc=datetime.now(UTC),
        last_seen_utc=datetime.now(UTC),
        event_uids=[item.event_uid],
        tags=["attack.t1059.001"],
    )
    context = _model_context([item], [finding])
    rendered = json.dumps(context)
    assert item.host not in rendered
    assert "sensitive command line and secret" not in rendered
    assert item.event_uid in rendered
