from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest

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


def _config(**overrides: object) -> LlamaFirewallClientConfig:
    values: dict[str, object] = {
        "base_url": "https://llamafirewall.internal",
        "api_key": "test-sidecar-secret",
        "scan_mode": "enforce",
        "default_timeout_ms": 10000,
        "max_payload_kb": 512,
    }
    values.update(overrides)
    return LlamaFirewallClientConfig(**values)  # type: ignore[arg-type]


def test_successful_prompt_scan() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 4, "categories": ["benign"]},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    result = client.scan_prompt(prompt="hello")
    assert result["verdict"] == "safe"
    assert result["risk_score"] == 4
    assert result["categories"] == ["benign"]


def test_successful_agent_action_scan() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "unsafe", "risk_score": 88, "categories": ["agent_alignment"]},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    result = client.scan_agent_action(action_type="tool_call", target="shell")
    assert result["scanner"] == "agent_alignment"
    assert result["verdict"] == "unsafe"


def test_successful_code_scan() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 2, "categories": ["clean"]},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    result = client.scan_code(code="print('hello')", language="python")
    assert result["scanner"] == "code_shield"
    assert result["verdict"] == "safe"


def test_http_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    client = LlamaFirewallClient(
        _config(),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(LlamaFirewallTimeout):
        client.scan_prompt(prompt="hello")


def test_connection_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=request)

    client = LlamaFirewallClient(
        _config(),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(LlamaFirewallConnectionError):
        client.scan_prompt(prompt="hello")


@pytest.mark.parametrize("status_code", [400, 401, 429, 500, 503])
def test_http_error_status(status_code: int) -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(status_code, json={"error": "sidecar failure"}),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallHTTPError) as exc_info:
        client.scan_prompt(prompt="hello")
    assert exc_info.value.status_code == status_code


def test_invalid_json() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"not-json"),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidJSONError):
        client.scan_prompt(prompt="hello")


@pytest.mark.parametrize("verdict", ["maybe", "blocked", "ALLOW"])
def test_unknown_verdict_is_rejected(verdict: str) -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": verdict, "risk_score": 10, "categories": []},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidResponseError):
        client.scan_prompt(prompt="hello")


@pytest.mark.parametrize(
    "risk_score",
    ["high", True, -1, 101, 12.5, None],
)
def test_invalid_risk_score_is_rejected(risk_score: object) -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": risk_score, "categories": []},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidResponseError):
        client.scan_prompt(prompt="hello")


def test_oversized_payload_is_rejected() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 0, "categories": []},
        ),
    )
    client = LlamaFirewallClient(
        _config(max_payload_kb=1),
        client=httpx.Client(transport=transport),
    )
    with pytest.raises(LlamaFirewallPayloadTooLargeError):
        client.scan_prompt(prompt="x" * 2048)


def test_unknown_result_fields_are_rejected() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "verdict": "safe",
                "risk_score": 0,
                "categories": [],
                "unexpected_field": "rejected",
            },
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidResponseError):
        client.scan_prompt(prompt="hello")


def test_invalid_category_list_is_rejected() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 0, "categories": "not-a-list"},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidResponseError):
        client.scan_prompt(prompt="hello")


def test_combined_scan_aggregation() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/scan/prompt"):
            return httpx.Response(
                200,
                json={"verdict": "safe", "risk_score": 10, "categories": ["benign"]},
            )
        if request.url.path.endswith("/scan/agent"):
            return httpx.Response(
                200,
                json={"verdict": "unsafe", "risk_score": 90, "categories": ["alignment"]},
            )
        return httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 5, "categories": ["clean"]},
        )

    client = LlamaFirewallClient(
        _config(),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    result = client.scan_all(
        prompt="hello",
        action_type="tool_call",
        target="shell",
        code="print('hello')",
    )
    assert result["overall_verdict"] == "unsafe"
    assert result["overall_risk_score"] == 90
    assert set(result["scanners_run"]) == {
        "prompt_guard",
        "agent_alignment",
        "code_shield",
    }


def test_authentication_and_correlation_headers() -> None:
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(dict(request.headers))
        return httpx.Response(
            200,
            json={"verdict": "safe", "risk_score": 0, "categories": []},
        )

    client = LlamaFirewallClient(
        _config(),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.scan_prompt(prompt="hello", request_id="trace-test-123")
    assert captured["authorization"] == "Bearer test-sidecar-secret"
    assert captured["x-internal-api-key"] == "test-sidecar-secret"
    assert captured["x-ironclaw-integration"] == "llamafirewall"
    assert captured["x-ironclaw-request-id"] == "trace-test-123"


def test_client_close_and_no_post_after_close() -> None:
    underlying = MagicMock(spec=httpx.Client)
    underlying.close = MagicMock()
    client = LlamaFirewallClient(_config(), client=underlying)
    client.close()
    underlying.close.assert_called_once_with()
    with pytest.raises(LlamaFirewallClientError, match="client is closed"):
        client.scan_prompt(prompt="hello")


def test_health_endpoint() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/health")
        return httpx.Response(200, json={"status": "healthy", "model": "test-model"})

    client = LlamaFirewallClient(
        _config(),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert client.health()["status"] == "healthy"


def test_raw_prompt_and_code_not_in_exceptions() -> None:
    secret_prompt = "SENSITIVE_PROMPT_TEXT_9274"
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"verdict": "invalid-verdict", "risk_score": 0, "categories": []},
        ),
    )
    client = LlamaFirewallClient(_config(), client=httpx.Client(transport=transport))
    with pytest.raises(LlamaFirewallInvalidResponseError) as exc_info:
        client.scan_prompt(prompt=secret_prompt)
    assert secret_prompt not in str(exc_info.value)
