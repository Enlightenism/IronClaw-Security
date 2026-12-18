from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, NotRequired, TypedDict

from app.config import RISK_THRESHOLD_BLOCK_MIN
from app.services.guard_security_brain import GuardSecurityDecision

VerdictType = Literal["allow", "block"]


class EnforcedVerdict(TypedDict):
    # Core identity
    action_type: str
    target: str
    content: str
    # Final ruling
    verdict: VerdictType
    summary: str
    risk_score: int
    should_halt: bool
    should_warn: bool
    # Trace / audit
    scan_id: str | None
    matched_patterns: list[str]
    categories: list[str]
    decision_source: str
    policy_mode: str | None
    client_id: str | None
    session_id: str | None
    agent_id: str | None
    reasons: list[dict[str, object]]
    drift_report: dict[str, Any] | None
    # Guard telemetry
    guard_verdict: str | None
    guard_risk_score: int | None
    guard_confidence: float | None
    guard_latency_ms: float | None
    guard_model_name: str | None
    guard_signals: list[str]
    guard_summary: str | None
    guard_decided_at: str | None
    # Enforcer stamp
    enforced_at: str
    llamafirewall_status: NotRequired[str]
    llamafirewall_mode: NotRequired[str]
    llamafirewall_fail_closed: NotRequired[bool]
    llamafirewall_verdict: NotRequired[str]
    llamafirewall_risk_score: NotRequired[int]
    llamafirewall_categories: NotRequired[list[str]]
    llamafirewall_failure_reason: NotRequired[str | None]
    llamafirewall_latency_ms: NotRequired[int | None]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _max_verdict(a: str, b: str) -> VerdictType:
    return "allow" if a == "allow" and b == "allow" else "block"


def _extract_guard_telemetry(
    decision: GuardSecurityDecision | None,
) -> dict[str, Any]:
    if decision is None:
        return {
            "guard_verdict": None,
            "guard_risk_score": None,
            "guard_confidence": None,
            "guard_latency_ms": None,
            "guard_model_name": None,
            "guard_signals": [],
            "guard_summary": None,
            "guard_decided_at": None,
        }
    return {
        "guard_verdict": decision.verdict,
        "guard_risk_score": decision.risk_score,
        "guard_confidence": getattr(decision, "confidence", None),
        "guard_latency_ms": getattr(decision, "latency_ms", None),
        "guard_model_name": decision.model_name,
        "guard_signals": list(decision.signals),
        "guard_summary": decision.summary,
        "guard_decided_at": decision.decided_at,
    }


def enforce_verdict(
    *,
    action_type: str,
    target: str,
    content: str = "",
    verdict: VerdictType,
    summary: str,
    risk_score: int,
    should_halt: bool,
    should_warn: bool,
    scan_id: str | None = None,
    matched_patterns: list[str] | None = None,
    categories: list[str] | None = None,
    decision_source: str = "scan",
    policy_mode: str | None = None,
    client_id: str | None = None,
    session_id: str | None = None,
    agent_id: str | None = None,
    reasons: list[dict[str, object]] | None = None,
    drift_report: dict[str, Any] | None = None,
    guard_decision: GuardSecurityDecision | None = None,
    llamafirewall_status: str | None = None,
    llamafirewall_mode: str | None = None,
    llamafirewall_fail_closed: bool | None = None,
    llamafirewall_verdict: str | None = None,
    llamafirewall_risk_score: int | None = None,
    llamafirewall_categories: list[str] | None = None,
    llamafirewall_failure_reason: str | None = None,
    llamafirewall_latency_ms: int | None = None,
) -> EnforcedVerdict:
    guard_telemetry = _extract_guard_telemetry(guard_decision)

    # If the local guard produced a harder verdict, escalate; never downgrade.
    final_verdict: VerdictType = "allow" if verdict == "allow" else "block"
    if should_halt or should_warn:
        final_verdict = "block"
    if should_warn:
        reasons = list(reasons or []) + [
            {
                "source": "policy",
                "label": "Warning-only outcome blocked",
                "details": "Warning-only decisions are disabled; the action was blocked.",
                "score": min(max(risk_score, 0) / 100.0, 1.0),
            },
        ]
    if guard_decision is not None:
        previous_verdict = final_verdict
        final_verdict = _max_verdict(final_verdict, guard_decision.verdict)
        if final_verdict != previous_verdict:
            guard_reason: dict[str, object] = {
                "source": "ai",
                "label": "Guard security brain escalation",
                "details": guard_decision.summary,
                "score": min(guard_decision.risk_score / 100.0, 1.0),
            }
            reasons = list(reasons or []) + [guard_reason]

    final_risk_score = risk_score
    if final_verdict == "block":
        final_risk_score = max(final_risk_score, RISK_THRESHOLD_BLOCK_MIN)

    result = EnforcedVerdict(
        action_type=action_type,
        target=target,
        content=content,
        verdict=final_verdict,
        summary=summary,
        risk_score=final_risk_score,
        should_halt=final_verdict == "block",
        should_warn=False,
        scan_id=scan_id,
        matched_patterns=list(matched_patterns or []),
        categories=list(categories or []),
        decision_source=decision_source,
        policy_mode=policy_mode,
        client_id=client_id,
        session_id=session_id,
        agent_id=agent_id,
        reasons=list(reasons or []),
        drift_report=drift_report,
        guard_verdict=guard_telemetry["guard_verdict"],
        guard_risk_score=guard_telemetry["guard_risk_score"],
        guard_confidence=guard_telemetry["guard_confidence"],
        guard_latency_ms=guard_telemetry["guard_latency_ms"],
        guard_model_name=guard_telemetry["guard_model_name"],
        guard_signals=guard_telemetry["guard_signals"],
        guard_summary=guard_telemetry["guard_summary"],
        guard_decided_at=guard_telemetry["guard_decided_at"],
        enforced_at=_utc_now(),
    )
    if llamafirewall_status is not None:
        result["llamafirewall_status"] = llamafirewall_status
    if llamafirewall_mode is not None:
        result["llamafirewall_mode"] = llamafirewall_mode
    if llamafirewall_fail_closed is not None:
        result["llamafirewall_fail_closed"] = llamafirewall_fail_closed
    if llamafirewall_verdict is not None:
        result["llamafirewall_verdict"] = llamafirewall_verdict
    if llamafirewall_risk_score is not None:
        result["llamafirewall_risk_score"] = llamafirewall_risk_score
    if llamafirewall_categories is not None:
        result["llamafirewall_categories"] = list(llamafirewall_categories)
    if llamafirewall_failure_reason is not None:
        result["llamafirewall_failure_reason"] = llamafirewall_failure_reason
    if llamafirewall_latency_ms is not None:
        result["llamafirewall_latency_ms"] = llamafirewall_latency_ms
    return result
