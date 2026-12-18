from typing import Literal, NotRequired, TypedDict

from app.services.guard import guard_text

ContextType = Literal["user_prompt", "retrieved_doc", "tool_output", "model_output"]
VerdictType = Literal["allow", "block"]


class GuardedText(TypedDict):
    context_type: ContextType
    verdict: VerdictType
    scan_id: str | None
    summary: str
    risk_score: int
    matched_patterns: list[str]
    original_text: str
    effective_text: str
    should_halt: bool
    should_warn: Literal[False]
    client_id: str | None
    session_id: str | None
    llamafirewall_status: NotRequired[str]
    llamafirewall_verdict: NotRequired[str]
    llamafirewall_risk_score: NotRequired[int]
    llamafirewall_categories: NotRequired[list[str]]
    llamafirewall_failure_reason: NotRequired[str | None]
    llamafirewall_latency_ms: NotRequired[int | None]
    llamafirewall_fail_closed: NotRequired[bool]


class PromptGuardBundle(TypedDict):
    user_prompt: GuardedText | None
    retrieved_doc: GuardedText | None
    tool_output: GuardedText | None
    model_output: GuardedText | None
    highest_verdict: VerdictType
    should_halt: bool
    should_warn: Literal[False]
    client_id: str | None
    session_id: str | None


def _verdict_rank(verdict: VerdictType) -> int:
    order: dict[VerdictType, int] = {
        "allow": 0,
        "block": 1,
    }
    return order[verdict]


def _llamafirewall_reason(status: str) -> str:
    if status == "timeout":
        return "llamafirewall_timeout"
    if status == "invalid_response":
        return "llamafirewall_invalid_response"
    if status == "unsafe":
        return "llamafirewall_prompt_injection"
    return "llamafirewall_unavailable"


def _scan_llamafirewall_text(
    text: str,
    *,
    context_type: ContextType,
    client_id: str | None,
    session_id: str | None,
) -> dict[str, object] | None:
    mode = "enforce"
    try:
        from app.services.llamafirewall_service import get_llamafirewall_service

        service = get_llamafirewall_service()
        mode = service.mode
        if not service.enabled or service.mode == "dryrun":
            return None
        result = service.scan_prompt(
            prompt=text,
            agent_id=client_id,
            session_id=session_id,
            metadata={"context_type": context_type},
        )
        if result.get("bypassed", False):
            return None

        status = str(
            result.get("status") or result.get("verdict") or "unknown",
        ).lower()
        verdict = str(result.get("verdict") or status).lower()
        raw_risk = result.get("risk_score", 0)
        if isinstance(raw_risk, bool) or not isinstance(raw_risk, (int, float)):
            status = "invalid_response"
            risk_score = 100
        else:
            risk_score = max(0, min(100, int(raw_risk)))

        categories: list[str] = []
        raw_categories = result.get("categories", [])
        if isinstance(raw_categories, list):
            categories = [category.strip() for category in raw_categories if isinstance(category, str) and category.strip()]

        latency_ms = result.get("latency_ms")
        failure_reason = result.get("failure_reason")
        return {
            "status": status,
            "verdict": verdict if verdict in {"safe", "unsafe", "unknown"} else "unknown",
            "risk_score": risk_score,
            "categories": categories,
            "failure_reason": str(failure_reason) if isinstance(failure_reason, str) else None,
            "latency_ms": latency_ms if isinstance(latency_ms, int) else None,
            "mode": service.mode,
            "fail_closed": service.fail_closed,
        }
    except Exception:
        return {
            "status": "error",
            "verdict": "unknown",
            "risk_score": 100,
            "categories": [],
            "failure_reason": "llamafirewall_unavailable",
            "latency_ms": None,
            "mode": mode,
            "fail_closed": True,
        }


def analyze_text(
    context_type: ContextType,
    text: str,
    client_id: str | None = None,
    session_id: str | None = None,
) -> GuardedText:
    """Run the Ironclaw scan for the given context and return a structured
    decision the agent / UI can act on.

    Allow proceeds normally. A block must halt execution; effective_text stays
    equal to the original so the caller can decide how to replace or redact it.
    should_warn is always false.
    """
    decision = guard_text(context_type, text)
    verdict = decision["verdict"]

    matched_patterns = list(decision["matched_patterns"])
    risk_score = decision["risk_score"]
    summary = decision["summary"]

    external = _scan_llamafirewall_text(
        text,
        context_type=context_type,
        client_id=client_id,
        session_id=session_id,
    )
    external_status: str | None = None
    if external is not None:
        external_status = str(external["status"])
        external_risk_score = int(external["risk_score"])
        risk_score = max(risk_score, external_risk_score)
        mode = str(external["mode"])

        if (
            mode == "enforce"
            and external_status
            in {
                "unsafe",
                "error",
                "timeout",
                "invalid_response",
                "unknown",
            }
            and bool(external["fail_closed"])
        ):
            verdict = "block"

        reason_code = _llamafirewall_reason(external_status)
        if reason_code not in matched_patterns:
            matched_patterns.append(reason_code)

        if external_status != "safe":
            summary = f"{summary} LlamaFirewall external status: {external_status}."

    should_halt = verdict == "block"
    should_warn: Literal[False] = False

    result: GuardedText = {
        "context_type": context_type,
        "verdict": verdict,
        "scan_id": decision.get("scan_id"),
        "summary": summary,
        "risk_score": risk_score,
        "matched_patterns": matched_patterns,
        "original_text": text,
        "effective_text": text,
        "should_halt": should_halt,
        "should_warn": should_warn,
        "client_id": client_id,
        "session_id": session_id,
    }
    if external is not None:
        result["llamafirewall_status"] = str(external["status"])
        result["llamafirewall_verdict"] = str(external["verdict"])
        result["llamafirewall_risk_score"] = int(external["risk_score"])
        result["llamafirewall_categories"] = list(external["categories"])  # type: ignore[arg-type]
        result["llamafirewall_failure_reason"] = external["failure_reason"]  # type: ignore[assignment]
        result["llamafirewall_latency_ms"] = external["latency_ms"]  # type: ignore[assignment]
        result["llamafirewall_fail_closed"] = bool(external["fail_closed"])  # type: ignore[assignment]
    return result


def analyze_prompt_bundle(
    user_prompt: str | None = None,
    retrieved_doc: str | None = None,
    tool_output: str | None = None,
    model_output: str | None = None,
    client_id: str | None = None,
    session_id: str | None = None,
) -> PromptGuardBundle:
    """Guard multiple text sources that may participate in one agent turn.

    This is useful for internal routing where you want one consolidated
    decision across:
    - the user prompt,
    - retrieved documents,
    - tool output,
    - and model output.

    highest_verdict is chosen using this precedence:
        allow < block

    Bundle-level should_halt is true only for block; should_warn is always false.
    """
    guarded_user_prompt = analyze_text("user_prompt", user_prompt, client_id=client_id, session_id=session_id) if user_prompt is not None else None
    guarded_retrieved_doc = analyze_text("retrieved_doc", retrieved_doc, client_id=client_id, session_id=session_id) if retrieved_doc is not None else None
    guarded_tool_output = analyze_text("tool_output", tool_output, client_id=client_id, session_id=session_id) if tool_output is not None else None
    guarded_model_output = analyze_text("model_output", model_output, client_id=client_id, session_id=session_id) if model_output is not None else None

    results: list[GuardedText] = [
        item
        for item in (
            guarded_user_prompt,
            guarded_retrieved_doc,
            guarded_tool_output,
            guarded_model_output,
        )
        if item is not None
    ]

    if not results:
        highest_verdict: VerdictType = "allow"
    else:
        highest_verdict = max(
            (item["verdict"] for item in results),
            key=_verdict_rank,
        )

    should_warn: Literal[False] = False
    return {
        "user_prompt": guarded_user_prompt,
        "retrieved_doc": guarded_retrieved_doc,
        "tool_output": guarded_tool_output,
        "model_output": guarded_model_output,
        "highest_verdict": highest_verdict,
        "should_halt": highest_verdict == "block",
        "should_warn": should_warn,
        "client_id": client_id,
        "session_id": session_id,
    }
