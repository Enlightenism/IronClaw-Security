"""Sandbox-first return gate orchestrator. Fail closed."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
import logging
from typing import Any
import uuid

from app.config import RISK_THRESHOLD_ALLOW_MAX
from app.detection.outputsanitizer import build_output_sanitizer
from app.runtime.return_scanner import ALLOW_VERDICT, BLOCK_VERDICT, scan_return
from app.schemas.telemetry import TelemetryEventType
from app.services.actionexecuteservice import ActionExecutionRequest, get_action_execute_service
from app.services.audit_store import record_gate_audit_event
from app.services.detonationservice import build_detonation_service
from app.services.malwareservice import build_malware_service
from app.services.sandbox_broker_client import SandboxBrokerClient
from app.services.secretsredaction import build_secrets_redaction_service
from app.services.telemetry import append_telemetry_event
from app.supabaseclient import TOKENS_PER_UNIT

logger = logging.getLogger(__name__)

BLOCKED_REPLACEMENT_TEXT = "[BLOCKED BY IRONCLAW RETURN GATE] The original tool output was withheld because it failed the return-gate scan."
RETURN_SCAN_ACTION = "scan"
RETURN_SCAN_TIMEOUT_SECONDS = 10.0
RETURN_UNIT_ACTION = "return_scan"
RETURN_CHARS_PER_TOKEN = 4
RETURN_WINDOW_CHARS = TOKENS_PER_UNIT * RETURN_CHARS_PER_TOKEN
# Overlap keeps a pattern that straddles a window boundary whole in at least one window.
RETURN_WINDOW_OVERLAP_CHARS = 4_000
STAGE_SECURITY_GATE = "security_gate"
STAGE_SANDBOX = "sandbox"
STAGE_METERING = "metering"
STAGE_LLAMAFIREWALL = "llamafirewall"
FAIL_CLOSED_RISK_SCORE = 100


@dataclass(frozen=True)
class ReturnGateDecision:
    verdict: str
    sandbox_id: str
    stage: str
    reasons: list[str] = field(default_factory=list)
    risk_score: int = 0
    released_text: str | None = None
    external_status: str | None = None
    external_verdict: str | None = None
    external_risk_score: int | None = None
    external_categories: list[str] = field(default_factory=list)
    external_latency_ms: int | None = None
    external_request_id: str | None = None

    @property
    def blocked(self) -> bool:
        return self.verdict != ALLOW_VERDICT


def new_sandbox_id() -> str:
    return f"return-{uuid.uuid4().hex}"


def _block(sandbox_id: str, stage: str, reason: str) -> ReturnGateDecision:
    return ReturnGateDecision(BLOCK_VERDICT, sandbox_id, stage, [reason], FAIL_CLOSED_RISK_SCORE)


def _broker_decision(data: Any, sandbox_id: str) -> ReturnGateDecision:
    if not isinstance(data, Mapping):
        return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    risk_score = data.get("risk_score")
    reasons = data.get("reasons")
    if isinstance(risk_score, bool) or not isinstance(risk_score, int):
        return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    if not isinstance(reasons, list):
        return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    if data.get("verdict") == ALLOW_VERDICT and data.get("status") == "completed" and data.get("executor") == "render_isolated_analysis" and data.get("untrusted") is False:
        if not 0 <= risk_score <= RISK_THRESHOLD_ALLOW_MAX or reasons:
            return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
        released_text = data.get("released_text")
        if not isinstance(released_text, str):
            return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
        return ReturnGateDecision(
            ALLOW_VERDICT,
            sandbox_id,
            STAGE_SANDBOX,
            released_text=released_text,
        )
    if data.get("verdict") not in (ALLOW_VERDICT, BLOCK_VERDICT):
        return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    if data.get("verdict") == ALLOW_VERDICT and (data.get("status") != "completed" or data.get("executor") != "render_isolated_analysis" or data.get("untrusted") is not False):
        return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    if data.get("verdict") == BLOCK_VERDICT:
        if data.get("status") != "blocked" or data.get("executor") != "render_isolated_analysis" or data.get("untrusted") is not True or not reasons or data.get("released_text") is not None:
            return _block(sandbox_id, STAGE_SANDBOX, "invalid_sandbox_response")
    return _block(
        sandbox_id,
        STAGE_SANDBOX,
        str(data.get("reason") or "sandbox_blocked"),
    )


def split_return_windows(content: str) -> list[str]:
    if len(content) <= RETURN_WINDOW_CHARS:
        return [content]
    stride = RETURN_WINDOW_CHARS - RETURN_WINDOW_OVERLAP_CHARS
    windows: list[str] = []
    start = 0
    while True:
        end = start + RETURN_WINDOW_CHARS
        windows.append(content[start:end])
        if end >= len(content):
            return windows
        start += stride


def _metering_block(
    sandbox_id: str,
    *,
    owner_key: str | None,
    units: int,
    install_key_id: str | None,
    program: str | None,
) -> ReturnGateDecision | None:
    if not owner_key:
        return _block(sandbox_id, STAGE_METERING, "billing_owner_unresolved")
    try:
        receipt = get_action_execute_service().execute(
            ActionExecutionRequest(
                owner_key=owner_key,
                action_name=RETURN_UNIT_ACTION,
                requested_units=units,
                metadata={"sandbox_id": sandbox_id, "windows": units},
                install_key_id=install_key_id,
                program=program,
                event_id=f"{install_key_id}:{sandbox_id}" if install_key_id else None,
            )
        )
    except Exception:
        logger.exception("return gate unit metering failed; blocking", extra={"sandbox_id": sandbox_id})
        return _block(sandbox_id, STAGE_METERING, "usage_metering_unavailable")
    if not receipt.executed:
        return _block(sandbox_id, STAGE_METERING, "protection_units_unavailable")
    return None


def _record_decision(
    decision: ReturnGateDecision,
    *,
    platform: str,
    agent_id: str | None,
    client_id: str | None,
    session_id: str | None,
    owner_key: str | None,
    install_key_id: str | None = None,
) -> None:
    incomplete_reasons = {
        "scan_deadline_exceeded",
        "scan_queue_full",
        "scan_worker_failed",
        "scan_internal_error",
        "invalid_response",
    }
    service_failure_reasons = {
        "sidecar_unavailable",
        "sidecar_timeout",
        "sidecar_invalid_response",
    }
    timestamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    is_incomplete = decision.verdict == BLOCK_VERDICT and any(reason in incomplete_reasons for reason in decision.reasons)
    is_service_failure = decision.verdict == BLOCK_VERDICT and any(reason in service_failure_reasons for reason in decision.reasons)
    if is_service_failure:
        category = "service_failure"
    elif is_incomplete:
        category = "scan_incomplete"
    else:
        category = "detected_threat"
    severity = "critical" if is_incomplete else ("high" if decision.verdict == BLOCK_VERDICT else "low")
    threat_entry = {
        "category": category,
        "reason": decision.reasons[0] if decision.reasons else "sandbox_blocked",
        "severity": severity,
        "timestamp": timestamp,
    }
    try:
        append_telemetry_event(
            TelemetryEventType.RETURN_GATE_DECISION,
            {
                "sandbox_id": decision.sandbox_id,
                "verdict": decision.verdict,
                "stage": decision.stage,
                "reasons": decision.reasons,
                "risk_score": decision.risk_score,
                "platform": platform,
                "agent_id": agent_id,
                "client_id": client_id,
                "session_id": session_id,
                "category": category,
                "severity": severity,
                "timestamp": timestamp,
                "threat_entry": threat_entry,
            },
        )
    except Exception:
        logger.exception("return gate telemetry write failed", extra={"sandbox_id": decision.sandbox_id})
    record_gate_audit_event(
        gate="return",
        verdict=decision.verdict,
        platform=platform,
        reason_codes=decision.reasons,
        owner_key=owner_key,
        decision_id=decision.sandbox_id,
        session_id=session_id,
        agent_id=agent_id,
        details={
            "stage": decision.stage,
            "risk_score": decision.risk_score,
            "install_key_id": install_key_id,
            "category": category,
            "severity": severity,
            "timestamp": timestamp,
            "threat_entry": threat_entry,
        },
    )


def run_return_gate(
    *,
    platform: str,
    payload: dict[str, Any],
    content: str = "",
    action_type: str = "tool_output",
    target: str = "return",
    client_id: str | None = None,
    session_id: str | None = None,
    agent_id: str | None = None,
    broker_client: SandboxBrokerClient | None = None,
    owner_key: str | None = None,
    install_key_id: str | None = None,
    program: str | None = None,
) -> ReturnGateDecision:
    sandbox_id = new_sandbox_id()
    windows = split_return_windows(content)
    decision = _metering_block(
        sandbox_id,
        owner_key=owner_key,
        units=len(windows),
        install_key_id=install_key_id,
        program=program,
    )
    if decision is None:
        decision = _scan_windows(
            sandbox_id,
            windows,
            platform=platform,
            agent_id=agent_id,
            client_id=client_id,
            session_id=session_id,
            payload=payload,
            action_type=action_type,
            target=target,
            broker_client=broker_client,
        )
    if decision.verdict == ALLOW_VERDICT:
        decision = ReturnGateDecision(
            verdict=decision.verdict,
            sandbox_id=decision.sandbox_id,
            stage=decision.stage,
            reasons=list(decision.reasons),
            risk_score=decision.risk_score,
            released_text=content,
            external_status=decision.external_status,
            external_verdict=decision.external_verdict,
            external_risk_score=decision.external_risk_score,
            external_categories=list(decision.external_categories),
            external_latency_ms=decision.external_latency_ms,
            external_request_id=decision.external_request_id,
        )

    _record_decision(
        decision,
        platform=platform,
        agent_id=agent_id,
        client_id=client_id,
        session_id=session_id,
        owner_key=owner_key,
        install_key_id=install_key_id,
    )
    return decision


def run_streaming_return_gate(
    *,
    platform: str,
    content: str,
    action_type: str = "model_output",
    target: str = "stream",
    client_id: str | None = None,
    session_id: str | None = None,
    agent_id: str | None = None,
    broker_client: SandboxBrokerClient | None = None,
    owner_key: str | None = None,
    install_key_id: str | None = None,
    program: str | None = None,
) -> ReturnGateDecision:
    """Scan one streaming model-output window without changing full-return behavior."""
    sandbox_id = new_sandbox_id()
    windows = split_return_windows(content)
    last_external_status: str | None = None
    last_external_verdict: str | None = None
    last_external_risk_score: int | None = None
    last_external_categories: list[str] = []
    last_external_latency_ms: int | None = None
    last_external_request_id: str | None = None

    if owner_key:
        metering_decision = _metering_block(
            sandbox_id,
            owner_key=owner_key,
            units=len(windows),
            install_key_id=install_key_id,
            program=program,
        )
        if metering_decision is not None:
            _record_decision(
                metering_decision,
                platform=platform,
                agent_id=agent_id,
                client_id=client_id,
                session_id=session_id,
                owner_key=owner_key,
                install_key_id=install_key_id,
            )
            return metering_decision

    for index, window in enumerate(windows):
        sandbox_decision = _sandbox_decision(
            sandbox_id,
            platform=platform,
            agent_id=agent_id,
            content=window,
            payload={
                "source": "model_output",
                "model_output": window,
                "action_type": action_type,
            },
            target=target,
            broker_client=broker_client,
            window_index=index,
            window_count=len(windows),
        )
        if sandbox_decision.blocked:
            _record_decision(
                sandbox_decision,
                platform=platform,
                agent_id=agent_id,
                client_id=client_id,
                session_id=session_id,
                owner_key=owner_key,
                install_key_id=install_key_id,
            )
            return sandbox_decision

        try:
            scan = scan_return(
                {
                    "source": "model_output",
                    "model_output": window,
                    "action_type": action_type,
                },
                content=window,
                platform=platform,
                action_type=action_type,
                target=target,
                client_id=client_id,
                session_id=session_id,
                sandbox_allowed=True,
            )
        except Exception:
            logger.exception(
                "streaming return gate security scan failed; blocking",
                extra={"sandbox_id": sandbox_id, "window": index},
            )
            return _block(sandbox_id, STAGE_SECURITY_GATE, "return_scan_error")

        last_external_status = scan.external_status
        last_external_verdict = scan.external_verdict
        last_external_risk_score = scan.external_risk_score
        last_external_categories = list(scan.external_categories)
        last_external_latency_ms = scan.external_latency_ms
        last_external_request_id = scan.external_request_id

        if scan.blocked:
            external_reasons = {
                "sidecar_unavailable",
                "sidecar_timeout",
                "sidecar_invalid_response",
                "sidecar_unsafe_output",
            }
            stage = STAGE_LLAMAFIREWALL if any(reason in external_reasons for reason in scan.reasons) else STAGE_SECURITY_GATE
            decision = ReturnGateDecision(
                BLOCK_VERDICT,
                sandbox_id,
                stage,
                scan.reasons,
                scan.risk_score,
                released_text=None,
                external_status=scan.external_status,
                external_verdict=scan.external_verdict,
                external_risk_score=scan.external_risk_score,
                external_categories=list(scan.external_categories),
                external_latency_ms=scan.external_latency_ms,
                external_request_id=scan.external_request_id,
            )
            _record_decision(
                decision,
                platform=platform,
                agent_id=agent_id,
                client_id=client_id,
                session_id=session_id,
                owner_key=owner_key,
                install_key_id=install_key_id,
            )
            return decision

        isolated_result = _sanitize_isolated_return(
            sandbox_id=sandbox_id,
            content=window,
            payload={
                "source": "model_output",
                "model_output": window,
                "action_type": action_type,
            },
        )
        if isolated_result is not None:
            _record_decision(
                isolated_result,
                platform=platform,
                agent_id=agent_id,
                client_id=client_id,
                session_id=session_id,
                owner_key=owner_key,
                install_key_id=install_key_id,
            )
            return isolated_result

    decision = ReturnGateDecision(
        ALLOW_VERDICT,
        sandbox_id,
        STAGE_SANDBOX,
        released_text=content,
        external_status=last_external_status,
        external_verdict=last_external_verdict,
        external_risk_score=last_external_risk_score,
        external_categories=last_external_categories,
        external_latency_ms=last_external_latency_ms,
        external_request_id=last_external_request_id,
    )
    _record_decision(
        decision,
        platform=platform,
        agent_id=agent_id,
        client_id=client_id,
        session_id=session_id,
        owner_key=owner_key,
        install_key_id=install_key_id,
    )
    return decision


def _sanitize_isolated_return(
    *,
    sandbox_id: str,
    content: str,
    payload: Mapping[str, Any],
) -> ReturnGateDecision | None:
    payload_text = content
    redaction = build_secrets_redaction_service().redact_text(payload_text)
    if redaction.findings_detected > 0:
        return _block(
            sandbox_id,
            STAGE_SECURITY_GATE,
            "secret_redaction_block",
        )

    malware = build_malware_service().analyze_bytes(
        payload_text.encode("utf-8", errors="replace"),
        file_name=(str(payload.get("file_name") or payload.get("file_path") or "") or None),
    )
    if malware.verdict == BLOCK_VERDICT:
        return _block(
            sandbox_id,
            STAGE_SECURITY_GATE,
            "malware_text_assessment",
        )

    detonation = build_detonation_service().detonate_text(payload_text)
    if detonation.verdict == BLOCK_VERDICT:
        return _block(
            sandbox_id,
            STAGE_SECURITY_GATE,
            "detonation_text_assessment",
        )

    sanitizer = build_output_sanitizer().sanitize(
        payload_text,
        context="isolated_agent_output",
        redact_secrets=True,
        block_unsafe_commands=True,
    )
    if sanitizer.blocked:
        return _block(
            sandbox_id,
            STAGE_SECURITY_GATE,
            "output_sanitizer_block",
        )
    return None


def _scan_windows(
    sandbox_id: str,
    windows: list[str],
    *,
    platform: str,
    agent_id: str | None,
    client_id: str | None,
    session_id: str | None,
    payload: dict[str, Any],
    action_type: str,
    target: str,
    broker_client: SandboxBrokerClient | None,
) -> ReturnGateDecision:
    last_external_status: str | None = None
    last_external_verdict: str | None = None
    last_external_risk_score: int | None = None
    last_external_categories: list[str] = []
    last_external_latency_ms: int | None = None
    last_external_request_id: str | None = None

    for index, window in enumerate(windows):
        sandbox_decision = _sandbox_decision(
            sandbox_id,
            platform=platform,
            agent_id=agent_id,
            content=window,
            payload=payload,
            target=target,
            broker_client=broker_client,
            window_index=index,
            window_count=len(windows),
        )
        if sandbox_decision.blocked:
            return sandbox_decision

        try:
            scan = scan_return(
                payload,
                content=window,
                platform=platform,
                action_type=action_type,
                target=target,
                client_id=client_id,
                session_id=session_id,
                sandbox_allowed=True,
            )
        except Exception:
            logger.exception("return gate security scan failed; blocking", extra={"sandbox_id": sandbox_id, "window": index})
            return _block(sandbox_id, STAGE_SECURITY_GATE, "return_scan_error")
        last_external_status = scan.external_status
        last_external_verdict = scan.external_verdict
        last_external_risk_score = scan.external_risk_score
        last_external_categories = list(scan.external_categories)
        last_external_latency_ms = scan.external_latency_ms
        last_external_request_id = scan.external_request_id
        if scan.blocked:
            external_reasons = {
                "sidecar_unavailable",
                "sidecar_timeout",
                "sidecar_invalid_response",
                "sidecar_unsafe_output",
            }
            stage = STAGE_LLAMAFIREWALL if any(reason in external_reasons for reason in scan.reasons) else STAGE_SECURITY_GATE
            return ReturnGateDecision(
                BLOCK_VERDICT,
                sandbox_id,
                stage,
                scan.reasons,
                scan.risk_score,
                released_text=None,
                external_status=last_external_status,
                external_verdict=last_external_verdict,
                external_risk_score=last_external_risk_score,
                external_categories=last_external_categories,
                external_latency_ms=last_external_latency_ms,
                external_request_id=last_external_request_id,
            )
        isolated_result = _sanitize_isolated_return(
            sandbox_id=sandbox_id,
            content=window,
            payload=payload,
        )
        if isolated_result is not None:
            return isolated_result
    return ReturnGateDecision(
        ALLOW_VERDICT,
        sandbox_id,
        STAGE_SANDBOX,
        external_status=last_external_status,
        external_verdict=last_external_verdict,
        external_risk_score=last_external_risk_score,
        external_categories=last_external_categories,
        external_latency_ms=last_external_latency_ms,
        external_request_id=last_external_request_id,
    )


def _sandbox_decision(
    sandbox_id: str,
    *,
    platform: str,
    agent_id: str | None,
    content: str,
    payload: dict[str, Any],
    target: str,
    broker_client: SandboxBrokerClient | None,
    window_index: int,
    window_count: int,
) -> ReturnGateDecision:
    client = broker_client or SandboxBrokerClient()
    sandbox_payload = {
        "sandbox_id": sandbox_id,
        "platform": platform,
        "agent_id": agent_id,
        "content": content,
        "return": payload,
        "window": {"index": window_index, "count": window_count},
        "source": (payload["source"] if isinstance(payload.get("source"), str) else "unknown"),
    }
    try:
        data = client.run(RETURN_SCAN_ACTION, target, sandbox_payload, timeout_seconds=RETURN_SCAN_TIMEOUT_SECONDS)
    except Exception as exc:
        logger.exception("return gate broker call failed; blocking", extra={"sandbox_id": sandbox_id})
        reason = _sandbox_exception_reason(exc)
        return _block(sandbox_id, STAGE_SANDBOX, reason)
    return _broker_decision(data, sandbox_id)


def _sandbox_exception_reason(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "scan_deadline_exceeded"
    message = str(exc).strip().lower()
    for reason in (
        "scan_deadline_exceeded",
        "scan_queue_full",
        "scan_worker_failed",
        "scan_internal_error",
        "invalid_sandbox_response",
        "invalid_response",
        "broker_error",
    ):
        if reason in message:
            return reason
    return "broker_error"
