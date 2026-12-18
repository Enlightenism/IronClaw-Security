"""Security gate scanner that runs after a sandbox allows the isolated return."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from app.runtime.file_return_guard import FileReturnGuardDecision, evaluate_file_return
from app.runtime.network_guard import NetworkGuardDecision, evaluate_network_request
from app.runtime.tool_call_guard import ToolCallGuardDecision, evaluate_tool_call
from app.services.guard import guard_text
from app.services.guard_security_brain import build_guard_security_request, evaluate_guard_security_request

ALLOW_VERDICT = "allow"
BLOCK_VERDICT = "block"


@dataclass(frozen=True)
class ReturnScanResult:
    verdict: str
    risk_score: int
    reasons: list[str] = field(default_factory=list)
    external_status: str | None = None
    external_verdict: str | None = None
    external_risk_score: int | None = None
    external_categories: list[str] = field(default_factory=list)
    external_latency_ms: int | None = None
    external_request_id: str | None = None

    @property
    def blocked(self) -> bool:
        return self.verdict != ALLOW_VERDICT


GuardDecision = ToolCallGuardDecision | NetworkGuardDecision | FileReturnGuardDecision


def _flatten_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [text for item in value.values() for text in _flatten_strings(item)]
    if isinstance(value, list | tuple):
        return [text for item in value for text in _flatten_strings(item)]
    return []


def _bounded_external_text(
    content: str,
    payload: Mapping[str, Any],
    *,
    max_chars: int = 20_000,
) -> tuple[str, dict[str, Any]]:
    from app.services.secretsredaction import build_secrets_redaction_service

    parts = [content[:max_chars]]
    metadata: dict[str, Any] = {}

    url_value = payload.get("url")
    if isinstance(url_value, str) and url_value:
        parsed = urlparse(url_value)
        metadata["url_present"] = True
        metadata["url_scheme"] = parsed.scheme.lower()[:16] or "unknown"
        metadata["url_host"] = parsed.hostname[:128] if parsed.hostname else "unknown"

    for key in ("file_name", "file_path"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            metadata[f"{key}_present"] = True
            metadata[f"{key}_name"] = value.replace("\\", "/").rsplit("/", 1)[-1][:128]

    command = payload.get("command")
    if isinstance(command, str) and command:
        metadata["command_present"] = True
        metadata["command_length_bucket"] = "small" if len(command) <= 4096 else "bounded"

    if not metadata:
        for key in (
            "stdout",
            "stderr",
            "output",
            "result",
            "text",
            "model_output",
            "tool_output",
        ):
            value = payload.get(key)
            if isinstance(value, str) and value:
                parts.append(value[:max_chars])

    combined = "\n".join(part for part in parts if part)
    redaction = build_secrets_redaction_service().redact_text(combined[:max_chars])
    return redaction.text[:max_chars], metadata


def _guard_blocks(decision: GuardDecision, *, must_release: bool = False) -> bool:
    if not decision.allowed or decision.policy_verdict != ALLOW_VERDICT or decision.halted_by_boundary or decision.requires_review:
        return True
    return must_release and not decision.should_release


def scan_return(
    payload: Mapping[str, Any],
    *,
    content: str,
    platform: str,
    action_type: str,
    target: str,
    client_id: str | None = None,
    session_id: str | None = None,
    sandbox_allowed: bool = False,
) -> ReturnScanResult:
    if sandbox_allowed is not True:
        raise RuntimeError("return security scan requires an isolated sandbox allow")

    blocking_reasons: list[str] = []
    reasons: list[str] = []
    risk_scores: list[int] = []

    model_output_payload = str(payload.get("source") or "").strip().lower() == "model_output" or str(payload.get("action_type") or "").strip().lower() in {
        "model_output",
        "assistant_output",
    }
    if not model_output_payload:
        tool_decision = evaluate_tool_call(payload)
        risk_scores.append(tool_decision.risk_score)
        if _guard_blocks(tool_decision):
            blocking_reasons.append("tool_call_guard")
            reasons.append("tool_call_guard")
            reasons.extend(tool_decision.reasons)

    if "url" in payload:
        network_decision = evaluate_network_request(payload)
        risk_scores.append(network_decision.risk_score)
        if _guard_blocks(network_decision):
            blocking_reasons.append("network_guard")
            reasons.append("network_guard")
            reasons.extend(network_decision.reasons)

    if "file_name" in payload or "file_path" in payload:
        file_decision = evaluate_file_return(payload)
        risk_scores.append(file_decision.risk_score)
        if _guard_blocks(file_decision, must_release=True):
            blocking_reasons.append("file_return_guard")
            reasons.append("file_return_guard")
            reasons.extend(file_decision.reasons)

    text = "\n".join([content, *_flatten_strings(payload)])
    text_decision = guard_text("tool_output", text)
    if text_decision["verdict"] != ALLOW_VERDICT:
        blocking_reasons.append("text_classifier")
        reasons.append("text_classifier")
    risk_scores.append(text_decision["risk_score"])

    brain_request = build_guard_security_request(
        action_type=action_type,
        target=target,
        content=text,
        client_id=client_id,
        session_id=session_id,
        metadata={"platform": platform},
    )
    brain_decision = evaluate_guard_security_request(brain_request, mode="enforce")
    risk_scores.append(brain_decision.risk_score)
    if brain_decision.verdict != ALLOW_VERDICT:
        public_signals = [str(signal).strip() for signal in brain_decision.signals if str(signal).strip() and str(signal).strip().lower().replace("-", "_").replace(" ", "_") not in {"ai_brain", "brain", "gate", "guard", "block", "allow", "error"}]
        if public_signals:
            blocking_reasons.extend(dict.fromkeys(public_signals))
            reasons.extend(dict.fromkeys(public_signals))
        else:
            blocking_reasons.append("ai_brain")
            reasons.append("ai_brain")

    external_status: str | None = None
    external_verdict: str | None = None
    external_risk_score: int | None = None
    external_categories: list[str] = []
    external_latency_ms: int | None = None
    external_request_id: str | None = None

    try:
        from app.services.llamafirewall_service import get_llamafirewall_service

        service = get_llamafirewall_service()
        if service.enabled and service.mode != "dryrun":
            external_text, external_metadata = _bounded_external_text(content, payload)
            if client_id:
                external_metadata["client_id"] = client_id[:128]
            if action_type in {"tool_call", "agent_action", "shell_command", "network_request", "file_write", "file_edit"}:
                external_result = service.scan_action(
                    action_type=action_type,
                    target=target,
                    content=external_text,
                    agent_id=None,
                    session_id=session_id,
                    metadata=external_metadata,
                )
            elif action_type in {"code_scan", "scan_request"}:
                external_result = service.scan_code(
                    code=external_text,
                    language=str(external_metadata.get("language") or "unknown"),
                    agent_id=None,
                    session_id=session_id,
                    metadata=external_metadata,
                )
            else:
                external_result = service.scan_prompt(
                    prompt=external_text,
                    agent_id=None,
                    session_id=session_id,
                    metadata=external_metadata,
                )

            if not external_result.get("bypassed", False):
                fail_closed_value = external_result.get("fail_closed")
                fail_closed = fail_closed_value if isinstance(fail_closed_value, bool) else True
                external_status = str(
                    external_result.get("status") or external_result.get("verdict") or "unknown",
                ).lower()
                external_verdict = str(
                    external_result.get("verdict") or external_status,
                ).lower()
                raw_risk = external_result.get("risk_score", 0)
                if isinstance(raw_risk, bool) or not isinstance(raw_risk, (int, float)):
                    external_risk_score = 100
                    external_status = "invalid_response"
                else:
                    external_risk_score = max(0, min(100, int(raw_risk)))
                risk_scores.append(external_risk_score)

                raw_categories = external_result.get("categories", [])
                if isinstance(raw_categories, list):
                    external_categories = [category.strip() for category in raw_categories if isinstance(category, str) and category.strip()]

                latency_ms = external_result.get("latency_ms")
                if isinstance(latency_ms, int):
                    external_latency_ms = latency_ms
                request_id = external_result.get("request_id")
                if isinstance(request_id, str):
                    external_request_id = request_id

                external_reason: str | None = None
                if external_status == "unsafe":
                    external_reason = "sidecar_unsafe_output"
                elif external_status == "timeout":
                    external_reason = "sidecar_timeout"
                elif external_status == "invalid_response":
                    external_reason = "sidecar_invalid_response"
                elif external_status in {"error", "unknown"}:
                    external_reason = "sidecar_unavailable"

                if external_reason:
                    reasons.append(external_reason)
                    if service.mode == "enforce" and fail_closed:
                        blocking_reasons.append(external_reason)
    except Exception:
        external_status = "error"
        external_verdict = "unknown"
        external_risk_score = 100
        risk_scores.append(external_risk_score)
        reasons.append("sidecar_unavailable")
        try:
            from app.services.llamafirewall_service import get_llamafirewall_service

            if get_llamafirewall_service().mode == "enforce":
                blocking_reasons.append("sidecar_unavailable")
        except Exception:
            blocking_reasons.append("sidecar_unavailable")

    verdict = BLOCK_VERDICT if blocking_reasons else ALLOW_VERDICT
    return ReturnScanResult(
        verdict=verdict,
        risk_score=max(risk_scores),
        reasons=list(dict.fromkeys(reasons)),
        external_status=external_status,
        external_verdict=external_verdict,
        external_risk_score=external_risk_score,
        external_categories=external_categories,
        external_latency_ms=external_latency_ms,
        external_request_id=external_request_id,
    )
