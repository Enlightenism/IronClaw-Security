from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import llamafirewall as route_module


class DummyLlamaFirewallService:
    mode = "enforce"
    enabled = True

    def scan_prompt(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "scanner": "prompt_guard",
            "status": "safe",
            "verdict": "safe",
            "risk_score": 4,
            "categories": ["benign"],
            "failure_reason": None,
            "latency_ms": 12,
            "model": "test-model",
            "service": "test-service",
            "request_id": "trace-test",
            "bypassed": False,
        }

    def scan_action(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "scanner": "agent_alignment",
            "status": "unsafe",
            "verdict": "unsafe",
            "risk_score": 88,
            "categories": ["agent_alignment"],
            "failure_reason": None,
            "latency_ms": 18,
            "model": "test-model",
            "service": "test-service",
            "request_id": "trace-test",
            "bypassed": False,
        }

    def scan_code(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "scanner": "code_shield",
            "status": "safe",
            "verdict": "safe",
            "risk_score": 3,
            "categories": ["clean"],
            "failure_reason": None,
            "latency_ms": 9,
            "model": "test-model",
            "service": "test-service",
            "request_id": "trace-test",
            "bypassed": False,
        }

    def scan_all(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "status": "unsafe",
            "verdict": "unsafe",
            "risk_score": 88,
            "categories": ["agent_alignment"],
            "results": {},
            "scanners_run": ["prompt_guard", "agent_alignment", "code_shield"],
        }

    def health(self) -> dict[str, Any]:
        return {
            "status": "ready",
            "enabled": True,
            "reachable": True,
            "mode": "enforce",
            "required": False,
            "fail_closed": True,
            "circuit_open": False,
        }


def _app() -> FastAPI:
    app = FastAPI()
    app.include_router(route_module.router)
    route_module._AUDIT_EVENTS.clear()
    return app


def test_route_requires_auth(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={"prompt": "hello"},
    )
    assert response.status_code in {401, 403}


def test_prompt_scan_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={"prompt": "hello", "agent_id": "agent-1"},
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "safe"
    assert response.json()["trace_id"]


def test_agent_scan_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/action",
        json={
            "action_type": "tool_call",
            "target": "shell",
            "content": "run a command",
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "unsafe"
    assert response.json()["categories"] == ["agent_alignment"]


def test_code_scan_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/code",
        json={"code": "print('hello')", "language": "python"},
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert response.json()["scanner"] == "code_shield"


def test_combined_scan_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/all",
        json={
            "prompt": "hello",
            "action_type": "tool_call",
            "target": "shell",
            "code": "print('hello')",
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "unsafe"


def test_summary_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/summarize",
        json={
            "action_type": "prompt_submission",
            "target": "llm-input",
            "content": "hello",
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert "lf_verdict" in response.json()


def test_live_health_route(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.get(
        "/integrations/llamafirewall/health",
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert "api_key" not in response.json()


def test_caller_cannot_forge_scan_result(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan",
        json={
            "action_type": "prompt_submission",
            "target": "llm-input",
            "scan_result": {"verdict": "safe", "risk_score": 0},
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 422


def test_caller_cannot_send_unsafe_extra_fields(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={
            "prompt": "hello",
            "raw_prompt": "forged",
            "verdict": "allow",
            "api_key": "forged-secret",
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 422


def test_audit_event_creation_and_secrecy(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    route_module._AUDIT_EVENTS.clear()
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={"prompt": "SENSITIVE_PROMPT_TEXT"},
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    event_response = client.get(
        "/integrations/llamafirewall/audit/events",
        headers={"X-API-Key": "test-api-key"},
    )
    assert event_response.status_code == 200
    events = event_response.json()["events"]
    assert events
    event_text = str(events)
    assert "SENSITIVE_PROMPT_TEXT" not in event_text
    assert "api_key" not in event_text


def test_route_response_compatibility(monkeypatch) -> None:
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan",
        json={
            "action_type": "prompt_submission",
            "target": "llm-input",
            "content": "hello",
            "risk_score": 0,
        },
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    body = response.json()
    assert {"adapter_name", "platform", "mode", "verdict", "risk_score", "trace_id"} <= set(body)


def test_live_route_calls_service_once(monkeypatch) -> None:
    class _CountingService(DummyLlamaFirewallService):
        def __init__(self) -> None:
            self.prompt_calls = 0

        def scan_prompt(self, **kwargs: Any) -> dict[str, Any]:
            self.prompt_calls += 1
            return super().scan_prompt(**kwargs)

    service = _CountingService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())
    response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={"prompt": "hello"},
        headers={"X-API-Key": "test-api-key"},
    )
    assert response.status_code == 200
    assert service.prompt_calls == 1


def test_route_does_not_return_prompt_or_code(monkeypatch) -> None:
    secret_prompt = "SENSITIVE_PROMPT_TEXT"
    secret_code = "SENSITIVE_CODE_TEXT"
    service = DummyLlamaFirewallService()
    monkeypatch.setattr(route_module, "get_llamafirewall_service", lambda: service)
    client = TestClient(_app())

    prompt_response = client.post(
        "/integrations/llamafirewall/scan/prompt",
        json={"prompt": secret_prompt},
        headers={"X-API-Key": "test-api-key"},
    )
    code_response = client.post(
        "/integrations/llamafirewall/scan/code",
        json={"code": secret_code},
        headers={"X-API-Key": "test-api-key"},
    )

    assert secret_prompt not in prompt_response.text
    assert secret_code not in code_response.text
