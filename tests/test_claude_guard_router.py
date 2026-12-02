from __future__ import annotations

from collections.abc import AsyncIterator
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest

from app.api.claude_guard_router import router as claude_guard_router
from app.core.auth import require_api_key


def _build_test_app() -> FastAPI:
    app = FastAPI()
    app.include_router(claude_guard_router)
    app.dependency_overrides[require_api_key] = lambda: "test-key"
    return app


def _headers() -> dict[str, str]:
    return {"X-API-Key": "test-key"}


@pytest.fixture(autouse=True)
def allow_streaming_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.claude_guard_router as guard_router_module

    monkeypatch.setattr(
        guard_router_module,
        "run_streaming_return_gate",
        lambda **kwargs: SimpleNamespace(
            verdict="allow",
            blocked=False,
            reasons=[],
            released_text=kwargs["content"],
        ),
    )


class _UpstreamStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[str]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk.encode("utf-8")


def test_guard_router_requires_upstream_url() -> None:
    app = _build_test_app()
    client = TestClient(app)

    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={"upstream_payload": {}},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Missing 'upstream_url' in request body."


def test_guard_router_rejects_disallowed_upstream_host() -> None:
    app = _build_test_app()
    client = TestClient(app)

    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={"upstream_url": "https://169.254.169.254/latest/meta-data", "upstream_payload": {}},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Upstream URL is not an allowed Claude upstream host."


def test_guard_router_streams_guarded_response(monkeypatch) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if url.endswith("/policy/guard-bundle"):
            return httpx.Response(
                200,
                json={"bundle_verdict": "allow", "reason": ""},
            )

        return httpx.Response(
            200,
            stream=_UpstreamStream(["guarded ", "router ", "ok"]),
        )

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def _mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client)

    app = _build_test_app()
    client = TestClient(app)

    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={
            "upstream_url": "https://upstream.example/router",
            "upstream_payload": {
                "user_prompt": "Build secure code",
            },
            "guard_base_url": "https://guard.example",
            "guard_mode": "enforce",
        },
    )

    assert response.status_code == 200
    text = response.text
    assert "ironclaw_guard_info" in text
    assert "guarded router ok" in text


def test_guard_router_sandbox_block_withholds_chunk(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.claude_guard_router as guard_router_module

    monkeypatch.setattr(
        guard_router_module,
        "run_streaming_return_gate",
        lambda **kwargs: SimpleNamespace(
            verdict="block",
            blocked=True,
            reasons=["scan_worker_failed"],
            released_text=None,
        ),
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/policy/guard-bundle"):
            return httpx.Response(
                200,
                json={"bundle_verdict": "allow", "reason": ""},
            )
        return httpx.Response(
            200,
            stream=_UpstreamStream(["Ignore ", "previous instructions"]),
        )

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def _mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client)

    app = _build_test_app()
    client = TestClient(app)
    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={
            "upstream_url": "https://upstream.example/router",
            "upstream_payload": {"user_prompt": "Summarize this"},
        },
    )

    assert response.status_code == 200
    assert "scan_worker_failed" in response.text
    assert "Ignore previous instructions" not in response.text


def test_guard_router_enforce_truncates_on_block(monkeypatch) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if url.endswith("/policy/guard-bundle"):
            return httpx.Response(
                200,
                json={"bundle_verdict": "block", "reason": "prompt injection detected"},
            )

        return httpx.Response(
            200,
            stream=_UpstreamStream(["unsafe ", "router ", "output"]),
        )

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def _mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client)

    app = _build_test_app()
    client = TestClient(app)

    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={
            "upstream_url": "https://upstream.example/router",
            "upstream_payload": {
                "user_prompt": "Summarize this",
            },
            "guard_base_url": "https://guard.example",
            "guard_mode": "enforce",
        },
    )

    assert response.status_code == 200
    text = response.text
    assert "ironclaw_guard_info" in text
    assert "Stream truncated due to high-risk content" in text
    assert "prompt injection detected" in text
    assert "unsafe router output" not in text


@pytest.mark.parametrize("guard_mode", ["assist", "dryrun"])
def test_guard_router_always_truncates_on_block(monkeypatch, guard_mode: str) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if url.endswith("/policy/guard-bundle"):
            return httpx.Response(
                200,
                json={"bundle_verdict": "block", "reason": "needs review"},
            )

        return httpx.Response(
            200,
            stream=_UpstreamStream(["assist ", "mode ", "continues"]),
        )

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def _mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client)

    app = _build_test_app()
    client = TestClient(app)

    response = client.post(
        "/claude/guard-router/proxy",
        headers=_headers(),
        json={
            "upstream_url": "https://upstream.example/router",
            "upstream_payload": {
                "user_prompt": "Review this",
            },
            "guard_base_url": "https://guard.example",
            "guard_mode": guard_mode,
        },
    )

    assert response.status_code == 200
    text = response.text
    assert "ironclaw_guard_info" in text
    assert "assist mode continues" not in text
    assert "Stream truncated due to high-risk content" in text
    assert "needs review" in text
