from __future__ import annotations

import logging
from typing import Any, Literal, NotRequired, TypedDict

from app.config import RISK_THRESHOLD_ALLOW_MAX, RISK_THRESHOLD_BLOCK_MIN
from app.security.promptinjection import scanpromptinjectiondict
from app.services.scanner import perform_scan

logger = logging.getLogger(__name__)

ActionType = Literal[
    "file_write",
    "file_edit",
    "prompt_submission",
    "message",
    "shell_command",
    "network_request",
    "git_operation",
    "tool_call",
    "agent_action",
    "code_scan",
    "scan_request",
]
VerdictType = Literal["allow", "block"]


def normalize_action_type(action_type: str) -> str:
    normalized = action_type.strip().lower().replace("-", "_")
    compact = normalized.replace("_", "")
    if compact in {"httpfetch", "browseropen", "networkrequest"}:
        return "network_request"
    if compact in {"promptsubmission", "prompt"}:
        return "prompt_submission"
    if compact in {"toolcall", "agentaction"}:
        return "agent_action" if compact == "agentaction" else "tool_call"
    if compact in {"fileedit"}:
        return "file_edit"
    if compact in {"filewrite"}:
        return "file_write"
    if compact in {"shellcommand", "command"}:
        return "shell_command"
    if compact in {"codescan"}:
        return "code_scan"
    return normalized


class ActionGuardReason(TypedDict):
    source: Literal["scan", "promptinjection", "ai"]
    label: str
    details: str
    score: float | None


class ActionGuardDecision(TypedDict):
    action_type: ActionType
    verdict: VerdictType
    scan_id: str | None
    summary: str
    risk_score: int
    matched_patterns: list[str]
    categories: list[str]
    target: str
    content: str
    should_halt: bool
    should_warn: bool
    client_id: str | None
    session_id: str | None
    agent_id: str | None
    reasons: list[ActionGuardReason]
    drift_report: dict[str, Any] | None
    llamafirewall_status: NotRequired[str]
    llamafirewall_mode: NotRequired[str]
    llamafirewall_fail_closed: NotRequired[bool]
    llamafirewall_verdict: NotRequired[str]
    llamafirewall_risk_score: NotRequired[int]
    llamafirewall_categories: NotRequired[list[str]]
    llamafirewall_failure_reason: NotRequired[str | None]
    llamafirewall_latency_ms: NotRequired[int | None]
    llamafirewall_request_id: NotRequired[str | None]
    llamafirewall_model: NotRequired[str | None]
    llamafirewall_service: NotRequired[str | None]


def _score_based_verdict(score: int) -> VerdictType:
    return "block" if score > RISK_THRESHOLD_ALLOW_MAX else "allow"


def _pattern_based_verdict(matched_patterns: list[str]) -> VerdictType:
    return "block" if matched_patterns else "allow"


def _action_floor_verdict(action_type: ActionType) -> VerdictType:
    if action_type in (
        "shell_command",
        "network_request",
        "git_operation",
        "tool_call",
    ):
        return "block"
    return "allow"


def _build_action_summary(
    base_summary: str,
    action_type: ActionType,
    final_verdict: VerdictType,
    matched_patterns: list[str],
    risk_score: int,
) -> str:
    parts: list[str] = [base_summary.strip()]
    parts.append(f"Action type: {action_type}.")
    parts.append(f"Risk score: {risk_score}.")
    if matched_patterns:
        parts.append(f"Matched patterns: {', '.join(matched_patterns)}.")
    if final_verdict == "block":
        parts.append("Execution should be blocked.")
    else:
        parts.append("Execution is currently allowed.")
    return " ".join(part for part in parts if part)


def _build_reasons(
    *,
    risk_score: int,
    matched_patterns: list[str],
    action_type: ActionType,
    failed_checks: list[str],
    promptinjection_error: bool,
    promptinjection: dict[str, object] | None = None,
) -> list[ActionGuardReason]:
    reasons: list[ActionGuardReason] = []

    if risk_score >= RISK_THRESHOLD_BLOCK_MIN:
        reasons.append(
            {
                "source": "scan",
                "label": "Block-level risk score",
                "details": (f"Risk score {risk_score} meets the configured block threshold of {RISK_THRESHOLD_BLOCK_MIN}."),
                "score": min(risk_score / 100, 1.0),
            },
        )
    elif risk_score > RISK_THRESHOLD_ALLOW_MAX:
        reasons.append(
            {
                "source": "scan",
                "label": "Risk score exceeds allow threshold",
                "details": (f"Risk score {risk_score} exceeds the configured allow maximum of {RISK_THRESHOLD_ALLOW_MAX}."),
                "score": min(risk_score / 100, 1.0),
            },
        )

    if _action_floor_verdict(action_type) == "block":
        reasons.append(
            {
                "source": "scan",
                "label": "Sensitive action type",
                "details": (f"Action type {action_type} is blocked by the action security policy."),
                "score": min(risk_score / 100, 1.0),
            },
        )

    if failed_checks:
        reasons.append(
            {
                "source": "scan",
                "label": "Scan failed",
                "details": (f"Scan checks failed: {', '.join(failed_checks)}. The action was blocked."),
                "score": None,
            },
        )

    if promptinjection_error:
        reasons.append(
            {
                "source": "promptinjection",
                "label": "Prompt injection scan unavailable",
                "details": "Prompt injection scanning failed; the action was blocked.",
                "score": None,
            },
        )

    if matched_patterns:
        reasons.append(
            {
                "source": "scan",
                "label": "Matched detection patterns",
                "details": f"Matched patterns: {', '.join(matched_patterns)}.",
                "score": min(risk_score / 100, 1.0),
            },
        )

    if promptinjection and promptinjection.get("flagged") is True:
        for item in promptinjection.get("reasons", []):
            if not isinstance(item, dict):
                continue
            score_raw = item.get("score")
            score = None
            if score_raw is not None:
                try:
                    score = min(float(score_raw) / 100.0, 1.0)
                except (TypeError, ValueError):
                    score = None
            reasons.append(
                {
                    "source": "promptinjection",
                    "label": str(item.get("label") or "Prompt injection signal"),
                    "details": str(item.get("details") or ""),
                    "score": score,
                },
            )

    if not reasons:
        reasons.append(
            {
                "source": "scan",
                "label": "No elevated scan conditions",
                "details": "No elevated scan conditions were detected.",
                "score": 0.0,
            },
        )

    return reasons


def _llamafirewall_reason_code(
    *,
    status: str,
    scanner: str,
) -> str:
    if status == "timeout":
        return "llamafirewall_timeout"
    if status == "invalid_response":
        return "llamafirewall_invalid_response"
    if status in {"error", "unknown"}:
        return "llamafirewall_unavailable"
    if status == "unsafe":
        if scanner == "agent_alignment":
            return "llamafirewall_agent_alignment"
        if scanner == "code_shield":
            return "llamafirewall_code_shield"
        return "llamafirewall_prompt_injection"
    return ""


def _run_llamafirewall_scan(
    *,
    action_type: ActionType,
    target: str,
    content: str,
    agent_id: str | None,
    session_id: str | None,
    metadata: dict[str, Any] | None,
) -> dict[str, Any] | None:
    try:
        from app.services.llamafirewall_service import get_llamafirewall_service

        service = get_llamafirewall_service()
        if not service.enabled or service.mode == "dryrun":
            return None

        scan_metadata = dict(metadata or {})
        if action_type in {"prompt_submission", "message"}:
            return service.scan_prompt(
                prompt=content or target,
                agent_id=agent_id,
                session_id=session_id,
                metadata=scan_metadata,
            )
        if action_type in {
            "tool_call",
            "agent_action",
            "shell_command",
            "network_request",
            "file_write",
            "file_edit",
        }:
            return service.scan_action(
                action_type=action_type,
                target=target,
                content=content,
                agent_id=agent_id,
                session_id=session_id,
                metadata=scan_metadata,
            )
        if action_type in {"code_scan", "scan_request"}:
            return service.scan_code(
                code=content,
                language=str(scan_metadata.get("language") or "unknown"),
                agent_id=agent_id,
                session_id=session_id,
                metadata=scan_metadata,
            )
        if not service.enabled:
            return None
        return service.scan_all(
            prompt=content or target,
            action_type=action_type,
            target=target,
            content=content,
            code=content if scan_metadata.get("language") else None,
            language=str(scan_metadata.get("language") or "unknown"),
            agent_id=agent_id,
            session_id=session_id,
            metadata=scan_metadata,
        )
    except Exception:  # noqa: BLE001
        logger.exception("action_guard: LlamaFirewall scan failed")
        return {
            "scanner": "prompt_guard",
            "status": "error",
            "verdict": "unknown",
            "risk_score": 100,
            "categories": [],
            "failure_reason": "llamafirewall_unavailable",
            "latency_ms": None,
            "request_id": None,
            "bypassed": False,
        }


def _record_and_drift(
    *,
    agent_id: str,
    action_type: str,
    target: str,
    risk_score: int,
    session_id: str | None,
    client_id: str | None,
    matched_patterns: list[str],
) -> dict[str, Any] | None:
    try:
        from app.services.behavioral_baseline import get_behavioral_baseline_store

        store = get_behavioral_baseline_store()
        store.record_observation(
            agent_id=agent_id,
            action_type=action_type,
            target=target,
            risk_score=risk_score,
            session_id=session_id,
            client_id=client_id,
            matched_patterns=matched_patterns,
        )
        report = store.compute_drift(
            agent_id,
            session_id=session_id,
            client_id=client_id,
        )
        return report.to_dict()
    except Exception:  # noqa: BLE001
        return None


def _fire_verdict_event(
    *,
    tenant_id: str | None,
    verdict: VerdictType,
    action_type: ActionType,
    target: str,
    risk_score: int,
    scan_id: str | None,
    client_id: str | None,
    session_id: str | None,
    agent_id: str | None,
    matched_patterns: list[str],
) -> None:
    if not tenant_id:
        return
    try:
        from app.services.webhook_service import dispatch_event  # noqa: PLC0415

        event_type = f"guard.{verdict}"
        payload: dict[str, Any] = {
            "verdict": verdict,
            "action_type": action_type,
            "target": target,
            "risk_score": risk_score,
            "scan_id": scan_id,
            "client_id": client_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "matched_patterns": matched_patterns,
        }
        dispatch_event(tenant_id, event_type, payload)
    except Exception:  # noqa: BLE001
        pass


def analyze_action(
    action_type: ActionType,
    target: str,
    content: str = "",
    client_id: str | None = None,
    session_id: str | None = None,
    agent_id: str | None = None,
    tenant_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ActionGuardDecision:
    combined_text = f"{action_type}\nTARGET:\n{target}\nCONTENT:\n{content}".strip()
    scan_error = False
    try:
        result = perform_scan("text", combined_text)
        if not isinstance(result, dict):
            raise TypeError("Scanner returned an invalid result.")
    except Exception:  # noqa: BLE001
        logger.exception("action_guard: scan unavailable; blocking action")
        result = {
            "verdict": "block",
            "risk_score": 0,
            "matched_patterns": [],
            "failed_checks": ["scan_unavailable"],
            "summary": "Scan failed; request blocked.",
            "scan_id": None,
        }
        scan_error = True

    merged_metadata: dict[str, Any] = {
        "source": "action_guard",
        "clientid": client_id,
        "sessionid": session_id,
    }
    if metadata:
        merged_metadata.update(metadata)

    promptinjection_error = False
    try:
        promptinjection = scanpromptinjectiondict(
            actiontype=action_type,
            target=target,
            content=content,
            metadata=merged_metadata,
        )
        if not isinstance(promptinjection, dict):
            raise TypeError("Prompt injection scanner returned an invalid result.")
        prompt_risk_delta = int(promptinjection.get("riskdelta", 0))
        prompt_patterns = promptinjection.get("matchedpatterns", [])
        if not isinstance(prompt_patterns, list) or any(not isinstance(pattern, str) for pattern in prompt_patterns):
            raise TypeError("Prompt injection scanner returned invalid patterns.")
        prompt_categories = promptinjection.get("categories", [])
        if not isinstance(prompt_categories, list) or any(not isinstance(category, str) for category in prompt_categories):
            raise TypeError("Prompt injection scanner returned invalid categories.")
        if not isinstance(promptinjection.get("reasons", []), list):
            raise TypeError("Prompt injection scanner returned invalid reasons.")
    except Exception:  # noqa: BLE001
        logger.exception("action_guard: prompt injection scan failed; blocking action")
        promptinjection = {}
        prompt_risk_delta = 0
        prompt_patterns = []
        prompt_categories = []
        promptinjection_error = True

    llamafirewall_result = _run_llamafirewall_scan(
        action_type=action_type,
        target=target,
        content=content,
        agent_id=agent_id,
        session_id=session_id,
        metadata=merged_metadata,
    )
    llamafirewall_mode = "enforce"
    try:
        from app.services.llamafirewall_service import get_llamafirewall_service

        llamafirewall_mode = get_llamafirewall_service().mode
    except Exception:  # noqa: BLE001
        llamafirewall_mode = "enforce"

    raw_verdict = result.get("verdict")
    invalid_scan_verdict = raw_verdict not in ("allow", "block")
    if invalid_scan_verdict:
        logger.error("action_guard: invalid scan verdict; blocking action")
        scan_verdict = "block"
        scan_error = True
    else:
        scan_verdict = raw_verdict

    raw_failed_checks = result.get("failed_checks", [])
    if not isinstance(raw_failed_checks, list) or any(not isinstance(check, str) for check in raw_failed_checks):
        logger.error("action_guard: invalid scan failure details; blocking action")
        failed_checks = ["invalid_failed_checks"]
        scan_error = True
    else:
        failed_checks = list(raw_failed_checks)
        scan_error = scan_error or bool(failed_checks)
    if invalid_scan_verdict and "invalid_scan_verdict" not in failed_checks:
        failed_checks.append("invalid_scan_verdict")

    raw_risk_score = result.get("risk_score")
    try:
        if isinstance(raw_risk_score, bool):
            raise TypeError("Scanner returned a boolean risk score.")
        base_risk_score = int(raw_risk_score)
    except (TypeError, ValueError, OverflowError):
        logger.exception("action_guard: invalid scan risk score; blocking action")
        base_risk_score = 0
        failed_checks.append("invalid_risk_score")
        scan_error = True

    raw_matched_patterns = result.get("matched_patterns", [])
    if not isinstance(raw_matched_patterns, list) or any(not isinstance(pattern, str) for pattern in raw_matched_patterns):
        logger.error("action_guard: invalid scan patterns; blocking action")
        matched_patterns = []
        failed_checks.append("invalid_matched_patterns")
        scan_error = True
    else:
        matched_patterns = list(raw_matched_patterns)

    for pattern in prompt_patterns:
        if pattern not in matched_patterns:
            matched_patterns.append(pattern)

    categories = list(prompt_categories)
    risk_score = min(max(base_risk_score + prompt_risk_delta, 0), 100)
    llamafirewall_status = "unknown"
    llamafirewall_verdict = "unknown"
    llamafirewall_categories: list[str] = []
    llamafirewall_failure_reason: str | None = None
    llamafirewall_latency_ms: int | None = None
    llamafirewall_request_id: str | None = None
    llamafirewall_model: str | None = None
    llamafirewall_service: str | None = None
    llamafirewall_reason_code: str | None = None
    llamafirewall_risk_score = 0
    llamafirewall_fail_closed = True

    if llamafirewall_result is not None and not llamafirewall_result.get("bypassed", False):
        fail_closed_value = llamafirewall_result.get("fail_closed")
        if isinstance(fail_closed_value, bool):
            llamafirewall_fail_closed = fail_closed_value
        status = str(llamafirewall_result.get("status") or llamafirewall_result.get("verdict") or "unknown").lower()
        verdict = str(llamafirewall_result.get("verdict") or status).lower()
        llamafirewall_status = status
        llamafirewall_verdict = verdict if verdict in {"safe", "unsafe", "unknown"} else "unknown"
        raw_lf_risk = llamafirewall_result.get("risk_score", 0)
        if isinstance(raw_lf_risk, bool) or not isinstance(raw_lf_risk, (int, float)):
            raw_lf_risk = 100
            llamafirewall_status = "invalid_response"
        lf_risk_score = max(0, min(100, int(raw_lf_risk)))
        llamafirewall_risk_score = lf_risk_score
        if llamafirewall_mode == "enforce" and llamafirewall_status in {
            "unsafe",
            "error",
            "timeout",
            "invalid_response",
            "unknown",
        }:
            risk_score = max(risk_score, lf_risk_score)

        raw_lf_categories = llamafirewall_result.get("categories", [])
        if isinstance(raw_lf_categories, list):
            for category in raw_lf_categories:
                if isinstance(category, str) and category.strip() and category not in llamafirewall_categories:
                    llamafirewall_categories.append(category)

        failure_reason = llamafirewall_result.get("failure_reason")
        if isinstance(failure_reason, str):
            llamafirewall_failure_reason = failure_reason
        latency_ms = llamafirewall_result.get("latency_ms")
        if isinstance(latency_ms, int):
            llamafirewall_latency_ms = latency_ms
        request_id = llamafirewall_result.get("request_id")
        if isinstance(request_id, str):
            llamafirewall_request_id = request_id
        model = llamafirewall_result.get("model")
        if isinstance(model, str):
            llamafirewall_model = model
        sidecar = llamafirewall_result.get("service")
        if isinstance(sidecar, str):
            llamafirewall_service = sidecar

        llamafirewall_reason_code = _llamafirewall_reason_code(
            status=llamafirewall_status,
            scanner=str(llamafirewall_result.get("scanner") or ""),
        )

    score_verdict = _score_based_verdict(risk_score)
    pattern_verdict = _pattern_based_verdict(matched_patterns)
    action_floor_verdict = _action_floor_verdict(action_type)
    llamafirewall_block = llamafirewall_mode == "enforce" and llamafirewall_fail_closed and llamafirewall_result is not None and not llamafirewall_result.get("bypassed", False) and llamafirewall_status in {"unsafe", "error", "timeout", "invalid_response", "unknown"}
    final_verdict: VerdictType = (
        "block"
        if (
            scan_error
            or llamafirewall_block
            or scan_verdict != "allow"
            or bool(matched_patterns)
            or bool(categories)
            or prompt_risk_delta > 0
            or bool(promptinjection.get("flagged"))
            or bool(promptinjection.get("shouldreview"))
            or bool(promptinjection.get("shouldquarantine"))
            or bool(promptinjection.get("reasons"))
            or promptinjection_error
            or score_verdict == "block"
            or pattern_verdict == "block"
            or action_floor_verdict == "block"
        )
        else "allow"
    )
    if final_verdict == "block":
        risk_score = max(risk_score, RISK_THRESHOLD_BLOCK_MIN)

    drift_report: dict[str, Any] | None = None
    if agent_id:
        drift_report = _record_and_drift(
            agent_id=agent_id,
            action_type=action_type,
            target=target,
            risk_score=risk_score,
            session_id=session_id,
            client_id=client_id,
            matched_patterns=matched_patterns,
        )
        if drift_report and drift_report.get("should_suspend") and drift_report.get("baseline_status") != "learning":
            final_verdict = "block"
            risk_score = max(risk_score, RISK_THRESHOLD_BLOCK_MIN)

    should_halt = final_verdict == "block"
    should_warn = False

    summary = _build_action_summary(
        base_summary=("Scan failed; request blocked." if failed_checks or scan_error else str(result.get("summary") or "Scan complete.")),
        action_type=action_type,
        final_verdict=final_verdict,
        matched_patterns=matched_patterns,
        risk_score=risk_score,
    )

    reasons = _build_reasons(
        risk_score=risk_score,
        matched_patterns=matched_patterns,
        action_type=action_type,
        failed_checks=failed_checks,
        promptinjection_error=promptinjection_error,
        promptinjection=promptinjection,
    )
    if llamafirewall_reason_code:
        reason_score = min(risk_score / 100.0, 1.0)
        reasons.append(
            {
                "source": "ai",
                "label": llamafirewall_reason_code,
                "details": (f"LlamaFirewall external scan returned {llamafirewall_status}."),
                "score": reason_score,
            },
        )

    raw_scan_id = result.get("scan_id")
    scan_id = raw_scan_id if isinstance(raw_scan_id, str) else None

    _fire_verdict_event(
        tenant_id=tenant_id,
        verdict=final_verdict,
        action_type=action_type,
        target=target,
        risk_score=risk_score,
        scan_id=scan_id,
        client_id=client_id,
        session_id=session_id,
        agent_id=agent_id,
        matched_patterns=matched_patterns,
    )

    result: ActionGuardDecision = {
        "action_type": action_type,
        "verdict": final_verdict,
        "scan_id": scan_id,
        "summary": summary,
        "risk_score": risk_score,
        "matched_patterns": matched_patterns,
        "categories": categories,
        "target": target,
        "content": content,
        "should_halt": should_halt,
        "should_warn": should_warn,
        "client_id": client_id,
        "session_id": session_id,
        "agent_id": agent_id,
        "reasons": reasons,
        "drift_report": drift_report,
    }
    if llamafirewall_result is not None:
        categories = list(
            dict.fromkeys(
                [
                    *categories,
                    *llamafirewall_categories,
                ],
            )
        )
        result["llamafirewall_status"] = llamafirewall_status  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_mode"] = llamafirewall_mode  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_fail_closed"] = llamafirewall_fail_closed  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_verdict"] = llamafirewall_verdict  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_risk_score"] = llamafirewall_risk_score  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_categories"] = list(llamafirewall_categories)  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_failure_reason"] = llamafirewall_failure_reason  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_latency_ms"] = llamafirewall_latency_ms  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_request_id"] = llamafirewall_request_id  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_model"] = llamafirewall_model  # type: ignore[typeddict-unknown-key]
        result["llamafirewall_service"] = llamafirewall_service  # type: ignore[typeddict-unknown-key]
    return result
