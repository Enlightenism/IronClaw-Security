from __future__ import annotations

from typing import Any
import uuid

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app.adapters.llamafirewall_adapter import (
    adapt_policy_decision_to_llamafirewall,
    build_llamafirewall_adapter_request,
    summarize_llamafirewall_adapter_response,
)
from app.core.auth import require_api_key
from app.orchestrator.policy_enforcer import evaluate_policy, initialize_policy_engine
from app.services.llamafirewall_service import get_llamafirewall_service

router = APIRouter(prefix="/integrations/llamafirewall", tags=["llamafirewall"])

_ENGINE = initialize_policy_engine(mode="enforce")
_AUDIT_EVENTS: list[dict[str, Any]] = []


def _build_trace_id() -> str:
    return str(uuid.uuid4())


def _append_audit_event(event: dict[str, Any]) -> None:
    _AUDIT_EVENTS.append(event)
    if len(_AUDIT_EVENTS) > 500:
        del _AUDIT_EVENTS[:-500]


class LlamaFirewallScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    content: str = ""
    prompt: str | None = None
    scanner_id: str | None = None
    policy_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    risk_score: int = Field(default=0, ge=0, le=100)
    mode: str = Field(default="enforce", pattern="^(enforce|monitor|dryrun)$")
    metadata: dict[str, Any] = Field(default_factory=dict)


def _perform_live_scan(payload: LlamaFirewallScanRequest) -> dict[str, Any]:
    service = get_llamafirewall_service()
    if payload.action_type in {"prompt_submission", "message"}:
        prompt = payload.prompt or payload.content or payload.target
        return service.scan_prompt(
            prompt=prompt,
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            metadata=dict(payload.metadata),
        )
    if payload.action_type in {"tool_call", "agent_action"}:
        return service.scan_action(
            action_type=payload.action_type,
            target=payload.target,
            content=payload.content,
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            metadata=dict(payload.metadata),
        )
    if payload.action_type == "scan_request":
        code = payload.content
        return service.scan_code(
            code=code,
            language=str(payload.metadata.get("language") or "unknown"),
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            metadata=dict(payload.metadata),
        )
    return service.scan_all(
        prompt=payload.prompt or payload.content or payload.target,
        action_type=payload.action_type,
        target=payload.target,
        content=payload.content,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )


class LlamaFirewallPromptScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(..., min_length=1)
    agent_id: str | None = None
    session_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LlamaFirewallAgentScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    content: str = ""
    agent_id: str | None = None
    session_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LlamaFirewallCodeScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1)
    language: str = "unknown"
    agent_id: str | None = None
    session_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LlamaFirewallCombinedScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str | None = None
    action_type: str | None = None
    target: str | None = None
    content: str = ""
    code: str | None = None
    language: str = "unknown"
    agent_id: str | None = None
    session_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


@router.post("/scan", dependencies=[Depends(require_api_key)])
def llamafirewall_scan(payload: LlamaFirewallScanRequest, request: Request) -> dict[str, Any]:
    trace_id = _build_trace_id()

    adapter_request = build_llamafirewall_adapter_request(
        action_type=payload.action_type,
        target=payload.target,
        content=payload.content,
        prompt=payload.prompt,
        scanner_id=payload.scanner_id,
        policy_id=payload.policy_id,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )

    decision = evaluate_policy(
        _ENGINE,
        adapter_request.to_policy_input(),
        risk_score=payload.risk_score,
    )

    service = get_llamafirewall_service()
    scan_result = _perform_live_scan(payload)
    effective_mode = service.mode

    adapter_response = adapt_policy_decision_to_llamafirewall(
        decision,
        mode=effective_mode,  # type: ignore[arg-type]
        trace_id=trace_id,
        request=adapter_request,
        scan_result=scan_result,
        metadata=dict(payload.metadata),
    )

    response = adapter_response.to_dict()
    response["trace_id"] = trace_id

    _append_audit_event(
        {
            "event_type": "llamafirewall_scan",
            "trace_id": trace_id,
            "verdict": adapter_response.verdict,
            "risk_score": adapter_response.risk_score,
            "lf_status": scan_result.get("status"),
            "lf_verdict": adapter_response.lf_verdict,
            "lf_categories": list(adapter_response.lf_categories),
            "lf_latency_ms": adapter_response.lf_latency_ms,
            "lf_service_status": scan_result.get("status") or "unknown",
        }
    )

    return response


@router.post("/scan/prompt", dependencies=[Depends(require_api_key)])
def llamafirewall_prompt_scan(payload: LlamaFirewallPromptScanRequest) -> dict[str, Any]:
    trace_id = _build_trace_id()
    result = get_llamafirewall_service().scan_prompt(
        prompt=payload.prompt,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )
    result["trace_id"] = trace_id
    _append_audit_event(
        {
            "event_type": "llamafirewall_prompt_scan",
            "trace_id": trace_id,
            "verdict": result.get("status") or result.get("verdict"),
            "risk_score": result.get("risk_score", 0),
            "lf_status": result.get("status"),
            "lf_categories": list(result.get("categories", [])),
            "lf_latency_ms": result.get("latency_ms"),
            "lf_service_status": result.get("status") or "unknown",
        }
    )
    return result


@router.post("/scan/action", dependencies=[Depends(require_api_key)])
def llamafirewall_action_scan(payload: LlamaFirewallAgentScanRequest) -> dict[str, Any]:
    trace_id = _build_trace_id()
    result = get_llamafirewall_service().scan_action(
        action_type=payload.action_type,
        target=payload.target,
        content=payload.content,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )
    result["trace_id"] = trace_id
    _append_audit_event(
        {
            "event_type": "llamafirewall_action_scan",
            "trace_id": trace_id,
            "verdict": result.get("status") or result.get("verdict"),
            "risk_score": result.get("risk_score", 0),
            "lf_status": result.get("status"),
            "lf_categories": list(result.get("categories", [])),
            "lf_latency_ms": result.get("latency_ms"),
            "lf_service_status": result.get("status") or "unknown",
        }
    )
    return result


@router.post("/scan/code", dependencies=[Depends(require_api_key)])
def llamafirewall_code_scan(payload: LlamaFirewallCodeScanRequest) -> dict[str, Any]:
    trace_id = _build_trace_id()
    result = get_llamafirewall_service().scan_code(
        code=payload.code,
        language=payload.language,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )
    result["trace_id"] = trace_id
    _append_audit_event(
        {
            "event_type": "llamafirewall_code_scan",
            "trace_id": trace_id,
            "verdict": result.get("status") or result.get("verdict"),
            "risk_score": result.get("risk_score", 0),
            "lf_status": result.get("status"),
            "lf_categories": list(result.get("categories", [])),
            "lf_latency_ms": result.get("latency_ms"),
            "lf_service_status": result.get("status") or "unknown",
        }
    )
    return result


@router.post("/scan/all", dependencies=[Depends(require_api_key)])
def llamafirewall_combined_scan(payload: LlamaFirewallCombinedScanRequest) -> dict[str, Any]:
    trace_id = _build_trace_id()
    result = get_llamafirewall_service().scan_all(
        prompt=payload.prompt,
        action_type=payload.action_type,
        target=payload.target,
        content=payload.content,
        code=payload.code,
        language=payload.language,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )
    result["trace_id"] = trace_id
    _append_audit_event(
        {
            "event_type": "llamafirewall_combined_scan",
            "trace_id": trace_id,
            "verdict": result.get("status") or result.get("verdict"),
            "risk_score": result.get("risk_score", 0),
            "lf_status": result.get("status"),
            "lf_categories": list(result.get("categories", [])),
            "lf_latency_ms": None,
            "lf_service_status": result.get("status") or "unknown",
        }
    )
    return result


@router.post("/scan/summarize", dependencies=[Depends(require_api_key)])
def llamafirewall_scan_summarize(payload: LlamaFirewallScanRequest, request: Request) -> dict[str, Any]:
    trace_id = _build_trace_id()

    adapter_request = build_llamafirewall_adapter_request(
        action_type=payload.action_type,
        target=payload.target,
        content=payload.content,
        prompt=payload.prompt,
        scanner_id=payload.scanner_id,
        policy_id=payload.policy_id,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        metadata=dict(payload.metadata),
    )

    decision = evaluate_policy(
        _ENGINE,
        adapter_request.to_policy_input(),
        risk_score=payload.risk_score,
    )

    service = get_llamafirewall_service()
    scan_result = _perform_live_scan(payload)
    effective_mode = service.mode

    adapter_response = adapt_policy_decision_to_llamafirewall(
        decision,
        mode=effective_mode,  # type: ignore[arg-type]
        trace_id=trace_id,
        request=adapter_request,
        scan_result=scan_result,
        metadata=dict(payload.metadata),
    )

    summary = summarize_llamafirewall_adapter_response(adapter_response)
    summary["trace_id"] = trace_id

    _append_audit_event(
        {
            "event_type": "llamafirewall_scan_summarize",
            "trace_id": trace_id,
            "verdict": adapter_response.verdict,
            "risk_score": adapter_response.risk_score,
            "lf_status": scan_result.get("status"),
            "lf_verdict": adapter_response.lf_verdict,
            "lf_categories": list(adapter_response.lf_categories),
            "lf_latency_ms": adapter_response.lf_latency_ms,
            "lf_service_status": scan_result.get("status") or "unknown",
        }
    )

    return summary


@router.get("/audit/events", dependencies=[Depends(require_api_key)])
def get_llamafirewall_audit_events(
    limit: int = Query(default=20, ge=1, le=200),
) -> dict[str, Any]:
    events = list(reversed(_AUDIT_EVENTS[-limit:]))
    return {
        "events": events,
        "count": len(events),
        "limit": limit,
    }


@router.get("/health", dependencies=[Depends(require_api_key)])
def llamafirewall_integration_health() -> dict[str, Any]:
    service_health = get_llamafirewall_service().health()
    return {
        "integration": "llamafirewall",
        **service_health,
        "routes": [
            "POST /integrations/llamafirewall/scan",
            "POST /integrations/llamafirewall/scan/prompt",
            "POST /integrations/llamafirewall/scan/action",
            "POST /integrations/llamafirewall/scan/code",
            "POST /integrations/llamafirewall/scan/all",
            "POST /integrations/llamafirewall/scan/summarize",
            "GET  /integrations/llamafirewall/audit/events",
            "GET  /integrations/llamafirewall/health",
        ],
    }
