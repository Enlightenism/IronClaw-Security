from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.adapters.base import (
    AdapterExecutionRequest,
    AdapterExecutionResult,
    BaseIntegrationAdapter,
)
from app.clients.llamafirewall_client import (
    LlamaFirewallClient,
    LlamaFirewallClientConfig,
)
from app.config import RISK_THRESHOLD_ALLOW_MAX, RISK_THRESHOLD_BLOCK_MIN
from app.orchestrator.policy_enforcer import (
    PolicyDecision,
    PolicyEngine,
    PolicyInput,
    evaluate_policy,
)
from app.services.integration_registry import (
    IntegrationRegistry,
    get_integration,
)
from app.services.llamafirewall_service import (
    LlamaFirewallService,
    get_llamafirewall_service,
)

AdapterVerdict = Literal["allow", "block"]
AdapterExecutionMode = Literal["monitor", "enforce", "dryrun"]
LlamaFirewallScanStatus = Literal["pending", "running", "completed", "failed", "timeout"]

_PROMPT_ACTION_TYPES = frozenset({"prompt_submission", "message"})
_AGENT_ACTION_TYPES = frozenset({"tool_call", "agent_action"})
_CODE_ACTION_TYPES = frozenset({"scan_request"})


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_text(value: str | None) -> str:
    return (value or "").strip()


def _extract_lf_verdict(scan_result: dict[str, Any]) -> str | None:
    """Extract the LlamaFirewall scanner's own verdict from a normalized scan result."""
    verdict = scan_result.get("verdict")
    if verdict and isinstance(verdict, str):
        return verdict.lower() or None
    status = scan_result.get("status")
    if status and isinstance(status, str) and status.lower() in {"safe", "unsafe", "unknown"}:
        return status.lower()
    return None


def _extract_lf_categories(scan_result: dict[str, Any]) -> list[str]:
    """Extract the LlamaFirewall scanner's attack categories from a normalized scan result."""
    cats = scan_result.get("categories", [])
    if isinstance(cats, list):
        return [str(c) for c in cats]
    return []


def _clean_external_categories(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    normalized: list[str] = []
    for category in value:
        if isinstance(category, str) and category.strip():
            item = category.strip()
            if item not in normalized:
                normalized.append(item)
    return normalized


def _reason_for_external_status(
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


def _external_reason_dict(reason_code: str, *, categories: list[str]) -> dict[str, Any]:
    category_text = ", ".join(categories[:5]) if categories else "external scan finding"
    return {
        "rule_id": reason_code,
        "name": reason_code,
        "verdict": "block",
        "risk_level": "high",
        "reason": category_text,
        "tags": ["llamafirewall"],
    }


def merge_llamafirewall_verdict(
    *,
    local_verdict: AdapterVerdict,
    local_risk_score: int,
    llamafirewall_result: dict[str, Any] | None,
    mode: AdapterExecutionMode = "enforce",
) -> dict[str, Any]:
    """Merge local IronClaw and external LlamaFirewall verdicts.

    Safe or monitor/dry-run external findings never override a local allow.
    Enforce mode fail-closes on unsafe, error, timeout, invalid, or unknown
    external results, but never clears an existing local block.
    """
    local = "block" if local_verdict == "block" else "allow"
    external = dict(llamafirewall_result or {})
    status = str(external.get("status") or external.get("verdict") or "unknown").lower()
    verdict = str(external.get("verdict") or status).lower()
    if status == "unknown" and verdict in {"safe", "unsafe"}:
        status = verdict

    bypassed = bool(external.get("bypassed", False))
    categories = _clean_external_categories(external.get("categories"))
    scanner = str(external.get("scanner") or "")
    fail_closed = external.get("fail_closed") if isinstance(external.get("fail_closed"), bool) else True

    no_external_result = not llamafirewall_result or bypassed or (status == "unknown" and verdict == "unknown" and not categories and external.get("bypass_reason"))

    try:
        external_risk = int(external.get("risk_score", 0))
    except (TypeError, ValueError):
        external_risk = 100
        status = "invalid_response"
    external_risk = max(0, min(100, external_risk))
    risk_score = max(max(0, min(100, local_risk_score)), external_risk)

    should_block = local == "block"
    reason_codes: list[str] = []

    if mode == "enforce" and fail_closed and not no_external_result:
        if status in {"unsafe", "error", "timeout", "invalid_response", "unknown"}:
            should_block = True
            reason_codes.append(_reason_for_external_status(status=status, scanner=scanner))

    return {
        "verdict": "block" if should_block else "allow",
        "risk_score": risk_score,
        "reason_codes": [code for code in reason_codes if code],
        "categories": categories,
        "lf_status": status,
        "lf_verdict": verdict if verdict in {"safe", "unsafe", "unknown"} else None,
    }


merge_llamafirewall_verdicts = merge_llamafirewall_verdict


@dataclass(slots=True)
class LlamaFirewallAdapterRequest:
    action_type: str
    target: str
    content: str = ""
    prompt: str | None = None
    scanner_id: str | None = None
    policy_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_policy_input(self) -> PolicyInput:
        merged_metadata: dict[str, Any] = dict(self.metadata)
        if self.prompt:
            merged_metadata["prompt"] = self.prompt
        if self.scanner_id:
            merged_metadata["scanner_id"] = self.scanner_id
        if self.policy_id:
            merged_metadata["policy_id"] = self.policy_id

        return PolicyInput(
            action_type=self.action_type,
            target=self.target,
            content=self.content,
            agent_id=self.agent_id,
            session_id=self.session_id,
            metadata=merged_metadata,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_type": self.action_type,
            "target": self.target,
            "content": self.content,
            "prompt": self.prompt,
            "scanner_id": self.scanner_id,
            "policy_id": self.policy_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True)
class LlamaFirewallAdapterResponse:
    """Normalized policy decision payload for LlamaFirewall scan submissions.

    Carries both the IronClaw policy verdict and the LlamaFirewall scanner's
    own verdict + attack categories so the audit log has both layers.
    """

    adapter_name: str
    platform: str
    mode: AdapterExecutionMode
    verdict: AdapterVerdict
    should_allow: bool
    should_warn: bool
    should_quarantine: bool
    should_block: bool
    should_hold: bool
    risk_score: int
    risk_level: str
    summary: str
    matched_rules: list[str] = field(default_factory=list)
    reasons: list[dict[str, Any]] = field(default_factory=list)
    # LlamaFirewall scanner layer — populated when a real scan was performed
    lf_verdict: str | None = None
    lf_categories: list[str] = field(default_factory=list)
    lf_scanner_results: dict[str, Any] = field(default_factory=dict)
    lf_risk_score: int = 0
    lf_failure_reason: str | None = None
    lf_latency_ms: int | None = None
    lf_model: str | None = None
    lf_service: str | None = None
    lf_fail_closed: bool | None = None
    # Internal: raw normalized scan result (not emitted by to_dict)
    scan_result: dict[str, Any] = field(default_factory=dict)
    decision_id: str | None = None
    trace_id: str | None = None
    reviewed_at: str = field(default_factory=_utc_now)
    request: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_name": self.adapter_name,
            "platform": self.platform,
            "mode": self.mode,
            "verdict": self.verdict,
            "should_allow": self.should_allow,
            "should_warn": self.should_warn,
            "should_quarantine": self.should_quarantine,
            "should_block": self.should_block,
            "should_hold": self.should_hold,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "summary": self.summary,
            "matched_rules": list(self.matched_rules),
            "reasons": list(self.reasons),
            "lf_verdict": self.lf_verdict,
            "lf_categories": list(self.lf_categories),
            "lf_scanner_results": dict(self.lf_scanner_results),
            "lf_risk_score": self.lf_risk_score,
            "lf_failure_reason": self.lf_failure_reason,
            "lf_latency_ms": self.lf_latency_ms,
            "lf_model": self.lf_model,
            "lf_service": self.lf_service,
            "lf_fail_closed": self.lf_fail_closed,
            "decision_id": self.decision_id,
            "trace_id": self.trace_id,
            "reviewed_at": self.reviewed_at,
            "request": dict(self.request),
            "metadata": dict(self.metadata),
        }


def build_llamafirewall_adapter_request(
    *,
    action_type: str,
    target: str,
    content: str = "",
    prompt: str | None = None,
    scanner_id: str | None = None,
    policy_id: str | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> LlamaFirewallAdapterRequest:
    normalized_action_type = _normalize_text(action_type)
    normalized_target = _normalize_text(target)

    if not normalized_action_type:
        raise ValueError("action_type is required")
    if not normalized_target:
        raise ValueError("target is required")

    return LlamaFirewallAdapterRequest(
        action_type=normalized_action_type,
        target=normalized_target,
        content=content or "",
        prompt=_normalize_text(prompt) or None,
        scanner_id=_normalize_text(scanner_id) or None,
        policy_id=_normalize_text(policy_id) or None,
        agent_id=_normalize_text(agent_id) or None,
        session_id=_normalize_text(session_id) or None,
        metadata=dict(metadata or {}),
    )


def adapt_policy_decision_to_llamafirewall(
    decision: PolicyDecision,
    *,
    mode: AdapterExecutionMode = "enforce",
    trace_id: str | None = None,
    request: LlamaFirewallAdapterRequest | None = None,
    scan_result: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> LlamaFirewallAdapterResponse:
    """Map a PolicyDecision into a LlamaFirewallAdapterResponse.

    When scan_result is supplied (from a real LlamaFirewall HTTP scan),
    the scanner's own verdict and attack categories are extracted and stored
    on lf_verdict / lf_categories so the audit log carries both layers.
    """
    local_verdict: AdapterVerdict = "allow" if decision.verdict == "allow" and decision.allow_execution is True and not decision.requires_review and not decision.matched_rules and 0 <= decision.risk_score <= RISK_THRESHOLD_ALLOW_MAX else "block"
    matched_rules = [match.rule_id for match in decision.matched_rules]
    reasons = [match.to_dict() for match in decision.matched_rules]

    resolved_scan: dict[str, Any] = dict(scan_result or {})
    lf_verdict = _extract_lf_verdict(resolved_scan)
    lf_categories = _extract_lf_categories(resolved_scan)
    external_bypassed = bool(resolved_scan.get("bypassed", False))
    if external_bypassed:
        lf_verdict = "unknown"
        lf_categories = []
    lf_risk_score = resolved_scan.get("risk_score")
    if isinstance(lf_risk_score, bool) or not isinstance(lf_risk_score, (int, float)):
        lf_risk_score = 0
    else:
        lf_risk_score = max(0, min(100, int(lf_risk_score)))

    merge = merge_llamafirewall_verdict(
        local_verdict=local_verdict,
        local_risk_score=decision.risk_score,
        llamafirewall_result=resolved_scan or None,
        mode=mode,
    )
    verdict: AdapterVerdict = merge["verdict"]

    for reason_code in merge["reason_codes"]:
        if reason_code not in matched_rules:
            matched_rules.append(reason_code)
            reasons.append(
                _external_reason_dict(
                    reason_code,
                    categories=lf_categories,
                ),
            )

    should_hold = verdict == "block"
    risk_score = max(merge["risk_score"], RISK_THRESHOLD_BLOCK_MIN) if should_hold else merge["risk_score"]
    risk_level = "high" if should_hold and decision.risk_level in {"low", "medium"} else decision.risk_level
    if not should_hold:
        if risk_score >= RISK_THRESHOLD_BLOCK_MIN:
            risk_level = "high"
        elif risk_score >= 30:
            risk_level = "medium"
        else:
            risk_level = "low"

    return LlamaFirewallAdapterResponse(
        adapter_name="ironclaw-llamafirewall",
        platform="llamafirewall",
        mode=mode,
        verdict=verdict,
        should_allow=verdict == "allow",
        should_warn=False,
        should_quarantine=False,
        should_block=verdict == "block",
        should_hold=should_hold,
        risk_score=risk_score,
        risk_level=risk_level,
        summary=decision.summary,
        matched_rules=matched_rules,
        reasons=reasons,
        lf_verdict=lf_verdict,
        lf_categories=lf_categories,
        lf_scanner_results=dict(resolved_scan),
        lf_risk_score=lf_risk_score,
        lf_failure_reason=(str(resolved_scan["failure_reason"]) if isinstance(resolved_scan.get("failure_reason"), str) else None),
        lf_latency_ms=(int(resolved_scan["latency_ms"]) if isinstance(resolved_scan.get("latency_ms"), int) else None),
        lf_model=(str(resolved_scan["model"]) if isinstance(resolved_scan.get("model"), str) else None),
        lf_service=(str(resolved_scan["service"]) if isinstance(resolved_scan.get("service"), str) else None),
        lf_fail_closed=(bool(resolved_scan["fail_closed"]) if isinstance(resolved_scan.get("fail_closed"), bool) else None),
        scan_result=resolved_scan,
        decision_id=decision.decision_id,
        trace_id=trace_id,
        request=request.to_dict() if request else {},
        metadata=dict(metadata or {}),
    )


def evaluate_llamafirewall_request(
    engine: PolicyEngine,
    request: LlamaFirewallAdapterRequest,
    *,
    risk_score: int = 0,
    mode: AdapterExecutionMode = "enforce",
    trace_id: str | None = None,
    scan_result: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> LlamaFirewallAdapterResponse:
    decision = evaluate_policy(
        engine,
        request.to_policy_input(),
        risk_score=risk_score,
    )
    return adapt_policy_decision_to_llamafirewall(
        decision,
        mode=mode,
        trace_id=trace_id,
        request=request,
        scan_result=scan_result,
        metadata=metadata,
    )


def summarize_llamafirewall_adapter_response(
    response: LlamaFirewallAdapterResponse,
) -> dict[str, Any]:
    """Compact summary for dashboards, logs, and telemetry.

    Includes both the IronClaw policy verdict and the LlamaFirewall scanner
    layer (lf_verdict, lf_categories) so audit consumers have full context.
    """
    return {
        "adapter_name": response.adapter_name,
        "platform": response.platform,
        "mode": response.mode,
        "verdict": response.verdict,
        "should_hold": response.should_hold,
        "risk_score": response.risk_score,
        "risk_level": response.risk_level,
        "summary": response.summary,
        "matched_rule_count": len(response.matched_rules),
        "lf_verdict": response.lf_verdict,
        "lf_categories": list(response.lf_categories),
        "lf_scanner_results": dict(response.lf_scanner_results),
        "lf_risk_score": response.lf_risk_score,
        "lf_failure_reason": response.lf_failure_reason,
        "lf_latency_ms": response.lf_latency_ms,
        "lf_model": response.lf_model,
        "lf_service": response.lf_service,
        "lf_fail_closed": response.lf_fail_closed,
        "decision_id": response.decision_id,
        "trace_id": response.trace_id,
        "reviewed_at": response.reviewed_at,
    }


@dataclass(slots=True)
class LlamaFirewallAdapter(BaseIntegrationAdapter):
    """Integration adapter for the LlamaFirewall prompt-injection scanning layer."""

    runtime: str = "llamafirewall"
    guard_mode: str = "prompt-guard"
    client_config: LlamaFirewallClientConfig | None = None
    llamafirewall_service: LlamaFirewallService | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.metadata.setdefault("integration_id", self.record.integration_id)
        self.metadata.setdefault("runtime", self.runtime)
        self.metadata.setdefault("guard_mode", self.guard_mode)

    def supported_action_types(self) -> list[str]:
        return [
            "prompt_submission",
            "tool_call",
            "message",
            "agent_action",
            "scan_request",
        ]

    def _run_scan(
        self,
        request: AdapterExecutionRequest,
    ) -> dict[str, Any]:
        service = self.llamafirewall_service
        owns_service = False
        if service is None and self.client_config is not None:
            scanners = []
            if self.client_config.enable_prompt_guard:
                scanners.append("prompt_guard")
            if self.client_config.enable_agent_alignment:
                scanners.append("agent_alignment")
            if self.client_config.enable_code_shield:
                scanners.append("code_shield")
            client = LlamaFirewallClient(self.client_config)
            service = LlamaFirewallService(
                enabled=True,
                mode=self.client_config.scan_mode,
                required=False,
                base_url=self.client_config.base_url,
                api_key=self.client_config.api_key,
                timeout_ms=self.client_config.default_timeout_ms,
                max_kb=self.client_config.max_payload_kb,
                fail_closed=True,
                scanners=scanners,
                client=client,
            )
            owns_service = True
        if service is None:
            service = get_llamafirewall_service()

        action_type = request.action_type
        payload = request.payload

        try:
            if action_type in _PROMPT_ACTION_TYPES:
                return service.scan_prompt(
                    prompt=str(payload.get("prompt") or payload.get("content") or request.target),
                    agent_id=str(payload["agent_id"]) if "agent_id" in payload else None,
                    session_id=str(payload["session_id"]) if "session_id" in payload else None,
                    metadata=dict(request.metadata),
                )

            if action_type in _AGENT_ACTION_TYPES:
                return service.scan_action(
                    action_type=action_type,
                    target=request.target,
                    content=str(payload.get("content") or ""),
                    agent_id=str(payload["agent_id"]) if "agent_id" in payload else None,
                    session_id=str(payload["session_id"]) if "session_id" in payload else None,
                    metadata=dict(request.metadata),
                )

            if action_type in _CODE_ACTION_TYPES:
                return service.scan_code(
                    code=str(payload.get("code") or payload.get("content") or ""),
                    language=str(payload.get("language") or "unknown"),
                    agent_id=str(payload["agent_id"]) if "agent_id" in payload else None,
                    session_id=str(payload["session_id"]) if "session_id" in payload else None,
                    metadata=dict(request.metadata),
                )

            return service.scan_all(
                prompt=str(payload.get("prompt") or payload.get("content") or None),
                action_type=action_type,
                target=request.target,
                content=str(payload.get("content") or ""),
                metadata=dict(request.metadata),
            )
        finally:
            if owns_service:
                service.close()

    def execute(self, request: AdapterExecutionRequest) -> AdapterExecutionResult:
        result = super().execute(request)

        if not result.success:
            return result

        scan_result = self._run_scan(request)

        mode: AdapterExecutionMode = "enforce"
        if self.llamafirewall_service is not None:
            mode = self.llamafirewall_service.mode  # type: ignore[assignment]
        elif self.client_config is not None:
            mode = self.client_config.scan_mode

        local_risk = request.payload.get("risk_score", 0)
        if isinstance(local_risk, bool) or not isinstance(local_risk, (int, float)):
            local_risk = 0
        local_risk = max(0, min(100, int(local_risk)))
        local_verdict: AdapterVerdict = "block" if request.metadata.get("should_block") is True or local_risk >= RISK_THRESHOLD_BLOCK_MIN else "allow"
        merged = merge_llamafirewall_verdict(
            local_verdict=local_verdict,
            local_risk_score=local_risk,
            llamafirewall_result=scan_result,
            mode=mode,
        )
        final_verdict: AdapterVerdict = merged["verdict"]

        if final_verdict == "block":
            result.status = "blocked"
            result.success = False
            result.summary = f"{self.record.name} blocked scan action '{request.action_type}' for target '{request.target}'."
        else:
            result.status = "guarded"
            result.summary = f"{self.record.name} guarded scan action '{request.action_type}' for target '{request.target}'."

        result.output["guard_applied"] = True
        result.output["execution_mode"] = "prompt-gated"
        result.output["scan_result"] = scan_result
        result.output["scan_performed"] = bool(scan_result)
        result.output["lf_verdict"] = _extract_lf_verdict(scan_result)
        result.output["lf_categories"] = _extract_lf_categories(scan_result)
        result.output["lf_risk_score"] = merged["risk_score"]
        result.output["lf_failure_reason"] = str(scan_result["failure_reason"]) if isinstance(scan_result.get("failure_reason"), str) else None
        result.output["final_verdict"] = final_verdict

        result.metadata["runtime"] = self.runtime
        result.metadata["guard_mode"] = self.guard_mode

        return result


def build_llamafirewall_adapter(
    registry: IntegrationRegistry,
    *,
    client_config: LlamaFirewallClientConfig | None = None,
    llamafirewall_service: LlamaFirewallService | None = None,
) -> LlamaFirewallAdapter:
    record = get_integration(registry, "integration-llamafirewall")
    if record is None:
        raise KeyError("unknown integration_id: integration-llamafirewall")

    return LlamaFirewallAdapter(
        record=record,
        protocol_version="1.0.0",
        health="ready",
        client_config=client_config,
        llamafirewall_service=llamafirewall_service,
        metadata={
            "integration_id": record.integration_id,
            "runtime": "llamafirewall",
            "guard_mode": "prompt-guard",
        },
    )
