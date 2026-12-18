from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Literal
import uuid

import httpx

LlamaFirewallScanMode = Literal["enforce", "monitor", "dryrun"]
LlamaFirewallScanner = Literal["prompt_guard", "agent_alignment", "code_shield"]

_VALID_SCAN_MODES = {"enforce", "monitor", "dryrun"}
_VALID_SCANNERS = {"prompt_guard", "agent_alignment", "code_shield"}
_ENDPOINT_MAP: dict[LlamaFirewallScanner, str] = {
    "prompt_guard": "scan/prompt",
    "agent_alignment": "scan/agent",
    "code_shield": "scan/code",
}
_HEALTH_PATH = "health"
_ALLOWED_RESULT_FIELDS = {
    "verdict",
    "result",
    "risk_score",
    "score",
    "categories",
    "labels",
    "message",
    "reason",
    "explanation",
    "details",
    "metadata",
    "model",
    "service",
    "latency_ms",
    "request_id",
}


class LlamaFirewallClientError(Exception):
    """Base exception for LlamaFirewall client failures."""


class LlamaFirewallTimeout(LlamaFirewallClientError):
    """The sidecar did not respond within the bounded timeout."""


class LlamaFirewallConnectionError(LlamaFirewallClientError):
    """The sidecar could not be reached."""


class LlamaFirewallHTTPError(LlamaFirewallClientError):
    """The sidecar returned a non-success HTTP status."""

    def __init__(self, status_code: int, request_id: str) -> None:
        super().__init__(
            f"llamafirewall HTTP status {status_code} (request_id={request_id})",
        )
        self.status_code = status_code
        self.request_id = request_id


class LlamaFirewallInvalidJSONError(LlamaFirewallClientError):
    """The sidecar returned malformed JSON."""


class LlamaFirewallInvalidResponseError(LlamaFirewallClientError):
    """The sidecar response did not match the strict result contract."""


class LlamaFirewallPayloadTooLargeError(LlamaFirewallClientError):
    """A request payload exceeded the configured byte limit."""

    def __init__(self, scanner: str, size_kb: float, max_kb: int) -> None:
        super().__init__(
            f"{scanner} payload exceeds the configured limit (size_kb={size_kb:.2f}, max_kb={max_kb})",
        )
        self.scanner = scanner
        self.size_kb = size_kb
        self.max_kb = max_kb


@dataclass(frozen=True, slots=True)
class LlamaFirewallClientConfig:
    base_url: str
    api_key: str
    scan_mode: LlamaFirewallScanMode = "enforce"
    default_timeout_ms: int = 10000
    max_payload_kb: int = 512
    enable_prompt_guard: bool = True
    enable_agent_alignment: bool = True
    enable_code_shield: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_url", self.base_url.strip().rstrip("/"))
        object.__setattr__(self, "api_key", self.api_key.strip())

        if not self.base_url:
            raise ValueError("llamafirewall base URL is required")
        if not self.api_key:
            raise ValueError("llamafirewall API key is required")
        if self.scan_mode not in _VALID_SCAN_MODES:
            raise ValueError("llamafirewall scan mode is invalid")
        if not 1000 <= self.default_timeout_ms <= 60000:
            raise ValueError("llamafirewall timeout must be between 1000 and 60000 ms")
        if not 1 <= self.max_payload_kb <= 4096:
            raise ValueError("llamafirewall payload limit must be between 1 and 4096 KB")

    @classmethod
    def from_env(cls) -> LlamaFirewallClientConfig:
        import os

        base_url = (os.environ.get("LLAMAFIREWALL_BASE_URL") or os.environ.get("IRONCLAW_LLAMAFIREWALL_BASE_URL") or "").rstrip("/")
        api_key = os.environ.get("LLAMAFIREWALL_API_KEY") or os.environ.get("IRONCLAW_LLAMAFIREWALL_API_KEY") or ""
        if not base_url or not api_key:
            raise RuntimeError(
                "LLAMAFIREWALL_BASE_URL and LLAMAFIREWALL_API_KEY must be set.",
            )

        mode = (os.environ.get("LLAMAFIREWALL_MODE") or os.environ.get("IRONCLAW_LLAMAFIREWALL_SCAN_MODE") or "enforce").lower()

        def _int_env(canonical: str, legacy: str, default: int) -> int:
            raw = os.environ.get(canonical)
            if raw is None:
                raw = os.environ.get(legacy)
            if raw is None:
                raw = str(default)
            try:
                return int(raw)
            except (TypeError, ValueError):
                raise RuntimeError(f"{canonical} must be an integer") from None

        timeout_ms = _int_env(
            "LLAMAFIREWALL_TIMEOUT_MS",
            "IRONCLAW_LLAMAFIREWALL_TIMEOUT_MS",
            10000,
        )
        max_kb = _int_env(
            "LLAMAFIREWALL_MAX_KB",
            "IRONCLAW_LLAMAFIREWALL_MAX_KB",
            512,
        )
        scanners_raw = os.environ.get("LLAMAFIREWALL_SCANNERS") or os.environ.get("IRONCLAW_LLAMAFIREWALL_SCANNERS") or "prompt_guard,agent_alignment,code_shield"
        scanners = {item.strip().lower() for item in scanners_raw.split(",") if item.strip()}
        invalid_scanners = scanners - _VALID_SCANNERS
        if invalid_scanners:
            raise ValueError("llamafirewall scanner list contains unsupported names")

        return cls(
            base_url=base_url,
            api_key=api_key,
            scan_mode=mode,  # type: ignore[arg-type]
            default_timeout_ms=timeout_ms,
            max_payload_kb=max_kb,
            enable_prompt_guard="prompt_guard" in scanners,
            enable_agent_alignment="agent_alignment" in scanners,
            enable_code_shield="code_shield" in scanners,
        )


class LlamaFirewallClient:
    """Strict synchronous HTTP client for the LlamaFirewall sidecar."""

    def __init__(
        self,
        config: LlamaFirewallClientConfig,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self._config = config
        timeout_seconds = config.default_timeout_ms / 1000.0
        self._timeout = httpx.Timeout(
            timeout_seconds,
            connect=min(timeout_seconds, 5.0),
        )
        self._client = client or httpx.Client(
            timeout=self._timeout,
            follow_redirects=False,
        )
        self._closed = False

    def _headers(self, request_id: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._config.api_key}",
            "X-Internal-API-Key": self._config.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-IronClaw-Integration": "llamafirewall",
            "X-IronClaw-Request-ID": request_id,
        }

    def _url(self, path: str) -> str:
        return f"{self._config.base_url.rstrip('/')}/{path.lstrip('/')}"

    def _ensure_open(self) -> None:
        if self._closed:
            raise LlamaFirewallClientError("llamafirewall client is closed")

    def _check_payload_size(
        self,
        scanner: str,
        payload: dict[str, Any],
    ) -> float:
        try:
            encoded = json.dumps(payload, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} payload could not be serialized",
            ) from exc
        size_kb = len(encoded.encode("utf-8")) / 1024.0
        if size_kb > self._config.max_payload_kb:
            raise LlamaFirewallPayloadTooLargeError(
                scanner,
                size_kb,
                self._config.max_payload_kb,
            )
        return size_kb

    def _post(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_open()
        resolved_request_id = request_id or str(uuid.uuid4())
        url = self._url(endpoint)

        try:
            resp = self._client.post(
                url,
                headers=self._headers(resolved_request_id),
                json=payload,
                timeout=self._timeout,
            )
        except httpx.TimeoutException as exc:
            raise LlamaFirewallTimeout(
                f"llamafirewall request timed out (request_id={resolved_request_id})",
            ) from exc
        except httpx.ConnectError as exc:
            raise LlamaFirewallConnectionError(
                f"llamafirewall sidecar connection failed (request_id={resolved_request_id})",
            ) from exc
        except httpx.RequestError as exc:
            raise LlamaFirewallConnectionError(
                f"llamafirewall sidecar request failed (request_id={resolved_request_id})",
            ) from exc

        status_code = getattr(resp, "status_code", None)
        if not isinstance(status_code, int):
            raise LlamaFirewallInvalidResponseError(
                f"llamafirewall returned an invalid HTTP status (request_id={resolved_request_id})",
            )
        if status_code < 200 or status_code >= 300:
            raise LlamaFirewallHTTPError(status_code, resolved_request_id)

        try:
            raw = resp.json()
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            raise LlamaFirewallInvalidJSONError(
                f"llamafirewall returned invalid JSON (request_id={resolved_request_id})",
            ) from exc

        if not isinstance(raw, dict):
            raise LlamaFirewallInvalidResponseError(
                f"llamafirewall JSON body must be an object (request_id={resolved_request_id})",
            )
        return raw

    def _normalize_response(
        self,
        scanner: str,
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        unknown_fields = set(raw) - _ALLOWED_RESULT_FIELDS
        if unknown_fields:
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned unknown result fields (request_id={raw.get('request_id') or 'unspecified'})",
            )

        verdict_value = raw.get("verdict", raw.get("result"))
        if not isinstance(verdict_value, str):
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned a missing or non-string verdict",
            )
        verdict = verdict_value.strip().lower()
        if verdict not in {"safe", "unsafe", "unknown"}:
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned an unknown verdict",
            )

        risk_value = raw.get("risk_score", raw.get("score"))
        if isinstance(risk_value, bool) or not isinstance(
            risk_value,
            (int, float),
        ):
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned a nonnumeric risk score",
            )
        if isinstance(risk_value, float) and not risk_value.is_integer():
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned an invalid risk score",
            )
        risk_score = int(risk_value)
        if not 0 <= risk_score <= 100:
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned an invalid risk score",
            )

        raw_categories = raw.get("categories", raw.get("labels", []))
        if not isinstance(raw_categories, list):
            raise LlamaFirewallInvalidResponseError(
                f"{scanner} returned an invalid category list",
            )
        categories: list[str] = []
        for category in raw_categories:
            if not isinstance(category, str) or not category.strip():
                raise LlamaFirewallInvalidResponseError(
                    f"{scanner} returned an invalid category list",
                )
            categories.append(category.strip())

        details: dict[str, Any] = {}
        for key in ("message", "reason", "explanation", "details", "metadata"):
            if key in raw:
                details[key] = raw[key]

        return {
            "scanner": scanner,
            "verdict": verdict,
            "risk_score": risk_score,
            "categories": categories,
            "details": details,
            "bypassed": False,
            "bypass_reason": None,
            "model": raw.get("model"),
            "service": raw.get("service"),
            "latency_ms": raw.get("latency_ms"),
            "request_id": raw.get("request_id"),
            "raw": dict(raw),
        }

    def _bypassed(self, scanner: str, reason: str) -> dict[str, Any]:
        return {
            "scanner": scanner,
            "verdict": "unknown",
            "risk_score": 0,
            "categories": [],
            "details": {},
            "bypassed": True,
            "bypass_reason": reason,
            "model": None,
            "service": None,
            "latency_ms": None,
            "request_id": None,
            "raw": {},
        }

    def health(
        self,
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        raw = self._post(
            _HEALTH_PATH,
            {},
            request_id=request_id,
        )
        if not raw:
            raise LlamaFirewallInvalidResponseError(
                "llamafirewall health response is empty",
            )
        return dict(raw)

    def scan_prompt(
        self,
        *,
        prompt: str,
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        scanner: LlamaFirewallScanner = "prompt_guard"
        if not self._config.enable_prompt_guard:
            return self._bypassed(scanner, "prompt_guard disabled in config")
        if self._config.scan_mode == "dryrun":
            return self._bypassed(scanner, "dryrun mode")

        payload: dict[str, Any] = {"prompt": prompt}
        if agent_id:
            payload["agent_id"] = agent_id
        if session_id:
            payload["session_id"] = session_id
        if metadata:
            payload["metadata"] = dict(metadata)

        self._check_payload_size(scanner, payload)
        raw = self._post(
            _ENDPOINT_MAP[scanner],
            payload,
            request_id=request_id,
        )
        return self._normalize_response(scanner, raw)

    def scan_agent_action(
        self,
        *,
        action_type: str,
        target: str,
        content: str = "",
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        scanner: LlamaFirewallScanner = "agent_alignment"
        if not self._config.enable_agent_alignment:
            return self._bypassed(scanner, "agent_alignment disabled in config")
        if self._config.scan_mode == "dryrun":
            return self._bypassed(scanner, "dryrun mode")

        payload: dict[str, Any] = {
            "action_type": action_type,
            "target": target,
            "content": content,
        }
        if agent_id:
            payload["agent_id"] = agent_id
        if session_id:
            payload["session_id"] = session_id
        if metadata:
            payload["metadata"] = dict(metadata)

        self._check_payload_size(scanner, payload)
        raw = self._post(
            _ENDPOINT_MAP[scanner],
            payload,
            request_id=request_id,
        )
        return self._normalize_response(scanner, raw)

    def scan_code(
        self,
        *,
        code: str,
        language: str = "unknown",
        agent_id: str | None = None,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        scanner: LlamaFirewallScanner = "code_shield"
        if not self._config.enable_code_shield:
            return self._bypassed(scanner, "code_shield disabled in config")
        if self._config.scan_mode == "dryrun":
            return self._bypassed(scanner, "dryrun mode")

        payload: dict[str, Any] = {"code": code, "language": language}
        if agent_id:
            payload["agent_id"] = agent_id
        if session_id:
            payload["session_id"] = session_id
        if metadata:
            payload["metadata"] = dict(metadata)

        self._check_payload_size(scanner, payload)
        raw = self._post(
            _ENDPOINT_MAP[scanner],
            payload,
            request_id=request_id,
        )
        return self._normalize_response(scanner, raw)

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
        request_id: str | None = None,
    ) -> dict[str, Any]:
        results: dict[str, dict[str, Any]] = {}

        if prompt is not None:
            results["prompt_guard"] = self.scan_prompt(
                prompt=prompt,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            )
        if action_type is not None and target is not None:
            results["agent_alignment"] = self.scan_agent_action(
                action_type=action_type,
                target=target,
                content=content,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            )
        if code is not None:
            results["code_shield"] = self.scan_code(
                code=code,
                language=language,
                agent_id=agent_id,
                session_id=session_id,
                metadata=metadata,
                request_id=request_id,
            )

        active = [result for result in results.values() if not result.get("bypassed", False)]
        if not active:
            overall_verdict = "unknown"
            overall_risk = 0
        elif any(result["verdict"] == "unsafe" for result in active):
            overall_verdict = "unsafe"
            overall_risk = max(result["risk_score"] for result in active)
        elif all(result["verdict"] == "safe" for result in active):
            overall_verdict = "safe"
            overall_risk = max(result["risk_score"] for result in active)
        else:
            overall_verdict = "unknown"
            overall_risk = max(result["risk_score"] for result in active)

        categories: list[str] = []
        for result in active:
            for category in result["categories"]:
                if category not in categories:
                    categories.append(category)

        return {
            "overall_verdict": overall_verdict,
            "overall_risk_score": overall_risk,
            "categories": categories,
            "scanners_run": list(results.keys()),
            "results": results,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._client.close()
