from __future__ import annotations

from app.adapters.llamafirewall_adapter import merge_llamafirewall_verdict


def test_safe_external_plus_allow_remains_allow():
    merged = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=0,
        llamafirewall_result={
            "status": "safe",
            "verdict": "safe",
            "risk_score": 5,
            "categories": [],
            "fail_closed": True,
        },
        mode="enforce",
    )
    assert merged["verdict"] == "allow"


def test_unsafe_external_plus_allow_blocks():
    merged = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=0,
        llamafirewall_result={
            "status": "unsafe",
            "verdict": "unsafe",
            "risk_score": 95,
            "categories": ["prompt_injection"],
            "fail_closed": True,
        },
        mode="enforce",
    )
    assert merged["verdict"] == "block"


def test_local_block_plus_safe_external_remains_block():
    merged = merge_llamafirewall_verdict(
        local_verdict="block",
        local_risk_score=95,
        llamafirewall_result={
            "status": "safe",
            "verdict": "safe",
            "risk_score": 0,
            "categories": [],
            "fail_closed": True,
        },
        mode="enforce",
    )
    assert merged["verdict"] == "block"


def test_fail_closed_false_does_not_override_monitor_or_dryrun():
    merged = merge_llamafirewall_verdict(
        local_verdict="allow",
        local_risk_score=0,
        llamafirewall_result={
            "status": "unsafe",
            "verdict": "unsafe",
            "risk_score": 95,
            "categories": ["prompt_injection"],
            "fail_closed": False,
            "bypassed": True,
        },
        mode="monitor",
    )
    assert merged["verdict"] == "allow"


def test_timeout_and_malformed_response_fail_closed():
    for status in ("timeout", "invalid_response", "error", "unknown"):
        merged = merge_llamafirewall_verdict(
            local_verdict="allow",
            local_risk_score=0,
            llamafirewall_result={
                "status": status,
                "verdict": "unknown",
                "risk_score": 100,
                "categories": [],
                "fail_closed": True,
            },
            mode="enforce",
        )
        assert merged["verdict"] == "block"
