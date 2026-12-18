from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hmac
from typing import Any
import uuid

from fastapi import FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from llamafirewall_service.config import SidecarConfig
from llamafirewall_service.scanner import LlamaFirewallScanner


class PromptScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=262144)
    agent_id: str | None = Field(default=None, max_length=256)
    session_id: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=512)
    content: str = Field(default="", max_length=262144)
    agent_id: str | None = Field(default=None, max_length=256)
    session_id: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CodeScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=262144)
    language: str = Field(default="unknown", max_length=64)
    agent_id: str | None = Field(default=None, max_length=256)
    session_id: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CombinedScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str | None = Field(default=None, max_length=262144)
    action_type: str | None = Field(default=None, max_length=128)
    target: str | None = Field(default=None, max_length=512)
    content: str = Field(default="", max_length=262144)
    code: str | None = Field(default=None, max_length=262144)
    language: str = Field(default="unknown", max_length=64)
    agent_id: str | None = Field(default=None, max_length=256)
    session_id: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)


def _load_config() -> SidecarConfig:
    return SidecarConfig.from_env()


config = _load_config()
scanner = LlamaFirewallScanner(config)


@asynccontextmanager
async def lifespan(app: FastAPI):
    scanner.warm_up()
    yield
    return


app = FastAPI(
    title="IronClaw LlamaFirewall Private Sidecar",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _authenticate(
    x_internal_api_key: str | None,
    authorization: str | None = None,
) -> None:
    candidate = x_internal_api_key
    if candidate is None and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()
    if candidate is None or not hmac.compare_digest(candidate, config.api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="internal authentication required",
        )


@app.middleware("http")
async def bound_request_size(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            size = int(content_length)
        except ValueError:
            return call_next(request)
        if size > config.max_payload_kb * 1024:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="payload exceeds configured limit",
            )
    return await call_next(request)


async def _run_scan(operation):
    try:
        return await asyncio.wait_for(
            operation,
            timeout=config.timeout_ms / 1000.0,
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="scanner timeout",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="scanner inference failed",
        ) from exc


@app.get("/health")
def health(
    x_internal_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate(x_internal_api_key, authorization)
    model_health = scanner.health()
    return {
        "status": model_health["status"],
        "service": config.model_service_name,
        "model_state": model_health["model_state"],
        "timeout_ms": config.timeout_ms,
    }


@app.post("/scan/prompt")
async def scan_prompt(
    payload: PromptScanRequest,
    x_internal_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_ironclaw_request_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate(x_internal_api_key, authorization)
    request_id = x_ironclaw_request_id or str(uuid.uuid4())
    result = await _run_scan(
        asyncio.to_thread(scanner.scan_prompt, payload.prompt),
    )
    response = result.to_dict()
    response["request_id"] = request_id
    return response


@app.post("/scan/agent")
async def scan_agent(
    payload: AgentScanRequest,
    x_internal_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_ironclaw_request_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate(x_internal_api_key, authorization)
    request_id = x_ironclaw_request_id or str(uuid.uuid4())
    result = await _run_scan(
        asyncio.to_thread(
            scanner.scan_action,
            action_type=payload.action_type,
            target=payload.target,
            content=payload.content,
        ),
    )
    response = result.to_dict()
    response["request_id"] = request_id
    return response


@app.post("/scan/code")
async def scan_code(
    payload: CodeScanRequest,
    x_internal_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_ironclaw_request_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate(x_internal_api_key, authorization)
    request_id = x_ironclaw_request_id or str(uuid.uuid4())
    result = await _run_scan(
        asyncio.to_thread(
            scanner.scan_code,
            payload.code,
            payload.language,
        ),
    )
    response = result.to_dict()
    response["request_id"] = request_id
    return response


@app.post("/scan/all")
async def scan_all(
    payload: CombinedScanRequest,
    x_internal_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_ironclaw_request_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate(x_internal_api_key, authorization)
    request_id = x_ironclaw_request_id or str(uuid.uuid4())
    result = await _run_scan(
        asyncio.to_thread(
            scanner.scan_all,
            prompt=payload.prompt,
            action_type=payload.action_type,
            target=payload.target,
            content=payload.content,
            code=payload.code,
            language=payload.language,
        ),
    )
    result["request_id"] = request_id
    return result


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=config.bind_host,
        port=config.port,
        log_level="info",
        access_log=False,
    )
