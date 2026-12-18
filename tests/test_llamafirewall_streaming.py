from __future__ import annotations

import pytest

from app.runtime import return_gate
from app.runtime.return_scanner import ReturnScanResult


class _FakeBroker:
    def __init__(self) -> None:
        self.calls = []

    def run(self, action_type, target, payload, **kwargs):
        self.calls.append(payload)
        return {
            "verdict": "allow",
            "status": "completed",
            "executor": "render_isolated_analysis",
            "reason": "clean",
            "reasons": [],
            "risk_score": 0,
            "untrusted": False,
            "released_text": payload["content"],
        }


def test_streaming_windows_are_scanned_once(monkeypatch: pytest.MonkeyPatch):
    broker = _FakeBroker()
    scan_calls = []

    def _scan(*args, **kwargs):
        scan_calls.append(dict(kwargs))
        return ReturnScanResult(
            verdict="allow",
            risk_score=0,
            reasons=[],
            external_status="safe",
            external_verdict="safe",
            external_risk_score=0,
        )

    monkeypatch.setattr(return_gate, "_metering_block", lambda *args, **kwargs: None)
    monkeypatch.setattr(return_gate, "scan_return", _scan)

    content = ("hello " * (return_gate.RETURN_WINDOW_CHARS // 6 + 2))[: return_gate.RETURN_WINDOW_CHARS + 1]
    decision = return_gate.run_streaming_return_gate(
        platform="claude_code",
        content=content,
        broker_client=broker,
        owner_key=None,
    )

    assert decision.verdict == "allow"
    assert len(scan_calls) == len(broker.calls)
    assert len(set(call["sandbox_allowed"] for call in scan_calls)) == 1
    assert all(call["sandbox_allowed"] is True for call in scan_calls)


def test_streaming_sandbox_block_prevents_external_scan(monkeypatch: pytest.MonkeyPatch):
    class _BlockBroker:
        def run(self, *args, **kwargs):
            return {
                "verdict": "block",
                "status": "blocked",
                "executor": "render_isolated_analysis",
                "reason": "pattern_match",
                "reasons": ["pattern_match"],
                "risk_score": 100,
                "untrusted": True,
                "released_text": None,
            }

    def _unexpected(*args, **kwargs):
        raise AssertionError("external scan ran before sandbox approval")

    monkeypatch.setattr(return_gate, "_metering_block", lambda *args, **kwargs: None)
    monkeypatch.setattr(return_gate, "scan_return", _unexpected)

    decision = return_gate.run_streaming_return_gate(
        platform="claude_code",
        content="unsafe",
        broker_client=_BlockBroker(),
    )
    assert decision.verdict == "block"
    assert decision.stage == return_gate.STAGE_SANDBOX
