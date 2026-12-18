from __future__ import annotations

from app.adapters.llamafirewall_adapter import merge_llamafirewall_verdict


def test_safe_external_and_local_allow():
    result = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=10,
        llamafirewall_result={"status": "safe", "verdict": "safe", "risk_score": 20, "categories": []},
        mode="enforce",
    )
    assert result["verdict"] == "allow"
    assert result["risk_score"] == 20


def test_maximum_risk_score_is_preserved():
    result = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=99,
        llamafirewall_result={"status": "unsafe", "verdict": "unsafe", "risk_score": 100, "categories": ["code_execution"]},
        mode="enforce",
    )
    assert result["risk_score"] == 100


def test_category_reason_preservation():
    result = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=0,
        llamafirewall_result={
            "status": "unsafe",
            "verdict": "unsafe",
            "risk_score": 95,
            "categories": ["prompt_injection", "jailbreak"],
            "scanner": "prompt_guard",
        },
        mode="enforce",
    )
    assert result["categories"] == ["prompt_injection", "jailbreak"]
    assert "llamafirewall_prompt_injection" in result["reason_codes"]


def test_monitor_mode_records_only():
    result = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=0,
        llamafirewall_result={"status": "unsafe", "verdict": "unsafe", "risk_score": 95, "categories": ["prompt_injection"]},
        mode="monitor",
    )
    assert result["verdict"] == "allow"
    assert result["categories"] == ["prompt_injection"]
