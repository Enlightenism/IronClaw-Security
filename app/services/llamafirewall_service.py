from __future__ import annotations

from dataclasses import dataclass
import logging
from threading import Lock
import time
from typing import Any, Literal
import uuid

from app.clients.llamafirewall_client import (
    LlamaFirewallClient,
    LlamaFirewallClientConfig,
    LlamaFirewallClientError,
    LlamaFirewallConnectionError,
    LlamaFirewallHTTPError,
    LlamaFirewallInvalidJSONError,
    LlamaFirewallInvalidResponseError,
    LlamaFirewallPayloadTooLargeError,
    LlamaFirewallTimeout,
)
from app.core.settings import get_settings
from app.services.audit_store import record_llamafirewall_audit_event
from app.services.telemetry import append_llamafirewall_telemetry

LlamaFirewallStatus = Literal[
    "safe",
    "unsafe",
    "unknown",
    "error",
    "timeout",
    "invalid_response",
]

_logger = logging.getLogger(__name__)
_CIRCUIT_FAILURE_THRESHOLD = 3
_CIRCUIT_COOLDOWN_SECONDS = 30.0


@dataclass(slots=True)
class _CircuitBreaker:
    consecutive_failures: int = 0
    open_until: float = 0.0

    def is_open(self, now: float) -> bool:
        return now < self.open_until

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.open_until = 0.0

    def record_failure(self) -> None:
        self.consecutive_failures += 1
        if self.consecutive_failures >= _CIRCUIT_FAILURE_THRESHOLD:
            self.open_until = time.monotonic() + _CIRCUIT_COOLDOWN_SECONDS


class LlamaFirewallService:
    """Singleton-facing service for every live LlamaFirewall interaction."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        mode: str = "enforce",
        required: bool = False,
        base_url: str = "",
        api_key: str = "",
        timeout_ms: int = 10000,
        max_kb: int = 512,
        fail_closed: bool = True,
        scanners: list[str] | None = None,
        client: LlamaFirewallClient | None = None,
    ) -> None:
        self.enabled = bool(enabled)
        self.mode = mode if mode in {"enforce", "monitor", "dryrun"} else "enforce"
        self.required = bool(required)
        self.base_url = base_url.strip().rstrip("/")
        self.fail_closed = bool(fail_closed)
        self.timeout_ms = timeout_ms
        self.max_kb = max_kb
        self.scanners = list(dict.fromkeys(scanners or ["prompt_guard", "agent_alignment", "code_shield"]))
        self._api_key_configured = bool(api_key)
        self._breaker = _CircuitBreaker()
        self._lock = Lock()
        self._closed = False

        if client is not None:
            self._client = client
        elif self.enabled and self.base_url and api_key:
            config = LlamaFirewallClientConfig(
                base_url=self.base_url,
                api_key=api_key,
                scan_mode=self.mode,
                default_timeout_ms=self.timeout_ms,
                max_payload_kb=self.max_kb,
                enable_prompt_guard="prompt_guard" in self.scanners,
                enable_agent_alignment="agent_alignment" in self.scanners,
                enable_code_shield="code_shield" in self.scanners,
            )
            self._client = LlamaFirewallClient(config)
        else:
            self._client = None

    @classmethod
    def from_settings(cls) -> LlamaFirewallService:
        settings = get_settings()
        return cls(
            enabled=settings.llamafirewall_enabled,
            mode=settings.llamafirewall_mode,
            required=settings.llamafirewall_required,
            base_url=settings.llamafirewall_base_url,
            api_key=settings.llamafirewall_api_key,
            timeout_ms=settings.llamafirewall_timeout_ms,
            max_kb=settings.llamafirewall_max_kb,
            fail_closed=settings.llamafirewall_fail_closed,
            scanners=settings.llamafirewall_scanners,
        )

    def _base_result(
        self,
        *,
        scanner: str,
        status: LlamaFirewallStatus,
        verdict: str,
        risk_score: int = 0,
        categories: list[str] | None = None,
        failure_reason: str | None = None,
        latency_ms: int | None = None,
        model: str | None = None,
        service: str | None = None,
        request_id: str | None = None,
        bypassed: bool = False,
        bypass_reason: str | None = None,
        fail_closed: bool | None = None,
    ) -> dict[str, Any]:
        return {
            "scanner": scanner,
            "status": status,
            "verdict": verdict,
            "risk_score": max(0, min(100, int(risk_score))),
            "categories": list(categories or []),
            "failure_reason": failure_reason,
            "latency_ms": latency_ms,
            "model": model,
            "service": service,
            "request_id": request_id,
            "bypassed": bypassed,
            "bypass_reason": bypass_reason,
            "fail_closed": self.fail_closed if fail_closed is None else bool(fail_closed),
        }

    def _status_from_exception(
        self,
        exc: BaseException,
    ) -> tuple[LlamaFirewallStatus, str]:
        if isinstance(exc, LlamaFirewallTimeout):
            return "timeout", "llamafirewall_timeout"
        if isinstance(exc, LlamaFirewallInvalidJSONError):
            return "invalid_response", "llamafirewall_invalid_response"
        if isinstance(exc, LlamaFirewallInvalidResponseError):
            return "invalid_response", "llamafirewall_invalid_response"
        if isinstance(exc, LlamaFirewallPayloadTooLargeError):
            return "invalid_response", "llamafirewall_payload_too_large"
        if isinstance(exc, (LlamaFirewallConnectionError, LlamaFirewallHTTPError)):
            return "error", "llamafirewall_unavailable"
        if isinstance(exc, LlamaFirewallClientError):
            return "error", "llamafirewall_unavailable"
        return "error", "llamafirewall_unavailable"

    def _execute(
        self,
        scanner: str,
        operation: Any,
    ) -> dict[str, Any]:
        if not self.enabled:
            return self._base_result(
                scanner=scanner,
                status="unknown",
                verdict="unknown",
                bypassed=True,
                bypass_reason="llamafirewall disabled",
                fail_closed=False,
            )

        if self.mode == "dryrun":
            return self._base_result(
                scanner=scanner,
                status="unknown",
                verdict="unknown",
                bypassed=True,
                bypass_reason="dryrun mode",
                fail_closed=False,
            )

        if self._client is None:
            return self._base_result(
                scanner=scanner,
                status="error",
                verdict="unknown",
                failure_reason="llamafirewall_unavailable",
            )

        now = time.monotonic()
        if self._breaker.is_open(now):
            return self._base_result(
                scanner=scanner,
                status="error",
                verdict="unknown",
                failure_reason="llamafirewall_unavailable",
            )

        request_id = str(uuid.uuid4())
        started = time.monotonic()
        try:
            raw = operation(request_id=request_id)
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            verdict = str(raw.get("verdict", "unknown")).lower()
            status: LlamaFirewallStatus
            if verdict == "safe":
                status = "safe"
            elif verdict == "unsafe":
                status = "unsafe"
            else:
                status = "unknown"

            if raw.get("bypassed", False):
                status = "unknown"
                verdict = "unknown"

            result = self._base_result(
                scanner=str(raw.get("scanner") or scanner),
                status=status,
                verdict=verdict,
                risk_score=int(raw.get("risk_score", 0)),
                categories=list(raw.get("categories", [])),
                latency_ms=latency_ms,
                model=raw.get("model"),
                service=raw.get("service"),
                request_id=request_id,
                bypassed=bool(raw.get("bypassed", False)),
                bypass_reason=raw.get("bypass_reason"),
            )
            self._breaker.record_success()
            append_llamafirewall_telemetry(
                status=status,
                verdict=verdict,
                risk_score=int(result["risk_score"]),
                categories=result["categories"],
                latency_ms=latency_ms,
                trace_id=request_id,
                scanner=scanner,
            )
            record_llamafirewall_audit_event(
                verdict=verdict,
                status=status,
                categories=result["categories"],
                latency_ms=latency_ms,
                trace_id=request_id,
            )
            return result
        except LlamaFirewallPayloadTooLargeError as exc:
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            status, failure_reason = self._status_from_exception(exc)
            append_llamafirewall_telemetry(
                status=status,
                verdict="unknown",
                risk_score=100,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
                scanner=scanner,
            )
            record_llamafirewall_audit_event(
                verdict="unknown",
                status=status,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
            )
            return self._base_result(
                scanner=scanner,
                status=status,
                verdict="unknown",
                failure_reason=failure_reason,
                latency_ms=latency_ms,
                request_id=request_id,
            )
        except (
            LlamaFirewallTimeout,
            LlamaFirewallConnectionError,
            LlamaFirewallHTTPError,
            LlamaFirewallInvalidJSONError,
            LlamaFirewallInvalidResponseError,
            LlamaFirewallClientError,
        ) as exc:
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            status, failure_reason = self._status_from_exception(exc)
            with self._lock:
                self._breaker.record_failure()
            _logger.warning(
                "llamafirewall_scan_failed",
                extra={
                    "event": "llamafirewall_scan_failed",
                    "status": status,
                    "scanner": scanner,
                    "request_id": request_id,
                },
            )
            append_llamafirewall_telemetry(
                status=status,
                verdict="unknown",
                risk_score=100,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
                scanner=scanner,
            )
            record_llamafirewall_audit_event(
                verdict="unknown",
                status=status,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
            )
            return self._base_result(
                scanner=scanner,
                status=status,
                verdict="unknown",
                failure_reason=failure_reason,
                latency_ms=latency_ms,
                request_id=request_id,
            )
        except Exception as exc:
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            status = "timeout" if isinstance(exc, TimeoutError) else "error"
            failure_reason = "llamafirewall_timeout" if status == "timeout" else "llamafirewall_unavailable"
            with self._lock:
                self._breaker.record_failure()
            _logger.warning(
                "llamafirewall_scan_failed",
                extra={
                    "event": "llamafirewall_scan_failed",
                    "status": status,
                    "scanner": scanner,
                    "request_id": request_id,
                },
            )
            append_llamafirewall_telemetry(
                status=status,
                verdict="unknown",
                risk_score=100,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
                scanner=scanner,
            )
            record_llamafirewall_audit_event(
                verdict="unknown",
                status=status,
                categories=[],
                latency_ms=latency_ms,
                trace_id=request_id,
            )
            return self._base_result(
                scanner=scanner,
                status=status,
                verdict="unknown",
                failure_reason=failure_reason,
                latency_ms=latency_ms,
                request_id=request_id,
            )

    def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "status": "disabled",
                "enabled": False,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": False,
            }

        if self.mode == "dryrun":
            return {
                "status": "ready",
                "enabled": True,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": False,
            }

        if self._client is None:
            return {
                "status": "invalid_configuration",
                "enabled": True,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": False,
            }

        if self._breaker.is_open(time.monotonic()):
            return {
                "status": "unavailable",
                "enabled": True,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": True,
            }

        try:
            raw = self._client.health()
            sanitized_sidecar: dict[str, Any] = {}
            for key in ("status", "health", "reachable", "version", "model", "service", "latency_ms"):
                value = raw.get(key)
                if isinstance(value, (str, int, float, bool)):
                    sanitized_sidecar[key] = value
            self._breaker.record_success()
            return {
                "status": "healthy",
                "enabled": True,
                "reachable": True,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": False,
                "sidecar": sanitized_sidecar,
            }
        except (
            LlamaFirewallTimeout,
            LlamaFirewallConnectionError,
            LlamaFirewallHTTPError,
            LlamaFirewallInvalidJSONError,
            LlamaFirewallInvalidResponseError,
            LlamaFirewallClientError,
        ) as exc:
            with self._lock:
                self._breaker.record_failure()
            status = (
                "timeout"
                if isinstance(exc, LlamaFirewallTimeout)
                else (
                    "degraded"
                    if isinstance(
                        exc,
                        (
                            LlamaFirewallInvalidJSONError,
                            LlamaFirewallInvalidResponseError,
                        ),
                    )
                    else "unavailable"
                )
            )
            return {
                "status": status,
                "enabled": True,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": self._breaker.is_open(time.monotonic()),
            }
        except Exception:
            with self._lock:
                self._breaker.record_failure()
            return {
                "status": "unavailable",
                "enabled": True,
                "reachable": False,
                "mode": self.mode,
                "required": self.required,
                "fail_closed": self.fail_closed,
                "circuit_open": self._breaker.is_open(time.monotonic()),
            }

    def scan_prompt(
        self,
        *,
        prompt: str,
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._client is None:
            return self._execute(
                "prompt_guard",
                lambda request_id: self._base_result(
                    scanner="prompt_guard",
                    status="error",
                    verdict="unknown",
                    failure_reason="llamafirewall_unavailable",
                    request_id=request_id,
                ),
            )
        return self._execute(
            "prompt_guard",
            lambda request_id: self._client.scan_prompt(
                prompt=prompt,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            ),
        )

    def scan_action(
        self,
        *,
        action_type: str,
        target: str,
        content: str = "",
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._client is None:
            return self._execute(
                "agent_alignment",
                lambda request_id: self._base_result(
                    scanner="agent_alignment",
                    status="error",
                    verdict="unknown",
                    failure_reason="llamafirewall_unavailable",
                    request_id=request_id,
                ),
            )
        return self._execute(
            "agent_alignment",
            lambda request_id: self._client.scan_agent_action(
                action_type=action_type,
                target=target,
                content=content,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            ),
        )

    def scan_code(
        self,
        *,
        code: str,
        language: str = "unknown",
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._client is None:
            return self._execute(
                "code_shield",
                lambda request_id: self._base_result(
                    scanner="code_shield",
                    status="error",
                    verdict="unknown",
                    failure_reason="llamafirewall_unavailable",
                    request_id=request_id,
                ),
            )
        return self._execute(
            "code_shield",
            lambda request_id: self._client.scan_code(
                code=code,
                language=language,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            ),
        )

    def scan_all(
        self,
        *,
        prompt: str | None = None,
        action_type: str | None = None,
        target: str | None = None,
        content: str = "",
        code: str | None = None,
        language: str = "unknown",
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        results: dict[str, dict[str, Any]] = {}

        if prompt is not None:
            results["prompt_guard"] = self.scan_prompt(
                prompt=prompt,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
            )
        if action_type is not None and target is not None:
            results["agent_alignment"] = self.scan_action(
                action_type=action_type,
                target=target,
                content=content,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
            )
        if code is not None:
            results["code_shield"] = self.scan_code(
                code=code,
                language=language,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
            )

        active = [result for result in results.values() if not result.get("bypassed", False)]
        if not active:
            overall_status: LlamaFirewallStatus = "unknown"
            overall_verdict = "unknown"
            overall_risk = 0
        elif any(result["status"] == "unsafe" for result in active):
            overall_status = "unsafe"
            overall_verdict = "unsafe"
            overall_risk = max(result["risk_score"] for result in active)
        elif any(result["status"] in {"error", "timeout", "invalid_response"} for result in active):
            error_result = next(result for result in active if result["status"] in {"error", "timeout", "invalid_response"})
            overall_status = error_result["status"]
            overall_verdict = "unknown"
            overall_risk = max(result["risk_score"] for result in active)
        elif all(result["status"] == "safe" for result in active):
            overall_status = "safe"
            overall_verdict = "safe"
            overall_risk = max(result["risk_score"] for result in active)
        else:
            overall_status = "unknown"
            overall_verdict = "unknown"
            overall_risk = max(result["risk_score"] for result in active)

        categories: list[str] = []
        for result in active:
            for category in result["categories"]:
                if category not in categories:
                    categories.append(category)

        return {
            "status": overall_status,
            "verdict": overall_verdict,
            "risk_score": overall_risk,
            "categories": categories,
            "results": results,
            "scanners_run": list(results.keys()),
            "fail_closed": self.fail_closed,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._client is not None:
            self._client.close()


_service_instance: LlamaFirewallService | None = None
_service_lock = Lock()
llamafirewall_service: LlamaFirewallService | None = None


def get_llamafirewall_service() -> LlamaFirewallService:
    global _service_instance
    global llamafirewall_service
    if _service_instance is not None:
        llamafirewall_service = _service_instance
        return _service_instance
    with _service_lock:
        if _service_instance is not None:
            llamafirewall_service = _service_instance
            return _service_instance
        _service_instance = LlamaFirewallService.from_settings()
        llamafirewall_service = _service_instance
        return _service_instance


def reset_llamafirewall_service() -> None:
    global _service_instance
    global llamafirewall_service
    with _service_lock:
        if _service_instance is not None:
            _service_instance.close()
        _service_instance = None
        llamafirewall_service = None
