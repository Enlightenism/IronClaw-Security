from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path


@dataclass(frozen=True, slots=True)
class SidecarConfig:
    bind_host: str
    port: int
    api_key: str
    timeout_ms: int
    max_payload_kb: int
    prompt_model_path: Path | None
    alignment_model_path: Path | None
    code_model_path: Path | None
    require_models: bool
    model_service_name: str

    @classmethod
    def from_env(cls) -> SidecarConfig:
        bind_host = os.environ.get("LLAMAFIREWALL_SIDECAR_BIND_HOST", "0.0.0.0").strip()
        if not _is_private_bind_host(bind_host):
            raise RuntimeError("LLAMAFIREWALL_SIDECAR_BIND_HOST must be a loopback or container-private address")

        port = _bounded_int("LLAMAFIREWALL_SIDECAR_PORT", 8080, 1024, 65535)
        timeout_ms = _bounded_int("LLAMAFIREWALL_SIDECAR_TIMEOUT_MS", 10000, 1000, 60000)
        max_payload_kb = _bounded_int("LLAMAFIREWALL_SIDECAR_MAX_KB", 512, 1, 4096)

        api_key = os.environ.get("LLAMAFIREWALL_SIDECAR_API_KEY", "").strip()
        if len(api_key) < 32:
            raise RuntimeError(
                "LLAMAFIREWALL_SIDECAR_API_KEY must be injected externally and contain at least 32 characters",
            )
        lowered_key = api_key.lower()
        if lowered_key in {"changeme", "replace-me", "example", "test", "dummy"} or "replace-with-" in lowered_key or lowered_key.startswith("test") or lowered_key.startswith("dummy"):
            raise RuntimeError("LLAMAFIREWALL_SIDECAR_API_KEY is a placeholder")

        require_models = os.environ.get(
            "LLAMAFIREWALL_SIDECAR_REQUIRE_MODELS",
            "false",
        ).strip().lower() in {"1", "true", "yes", "on"}

        return cls(
            bind_host=bind_host,
            port=port,
            api_key=api_key,
            timeout_ms=timeout_ms,
            max_payload_kb=max_payload_kb,
            prompt_model_path=_optional_path("LLAMAFIREWALL_PROMPT_MODEL_PATH"),
            alignment_model_path=_optional_path("LLAMAFIREWALL_ALIGNMENT_MODEL_PATH"),
            code_model_path=_optional_path("LLAMAFIREWALL_CODE_MODEL_PATH"),
            require_models=require_models,
            model_service_name=os.environ.get(
                "LLAMAFIREWALL_MODEL_SERVICE_NAME",
                "ironclaw-private-llamafirewall",
            ).strip()[:128]
            or "ironclaw-private-llamafirewall",
        )


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise RuntimeError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    return value


def _optional_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = path.resolve()
    return path


def _is_private_bind_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}:
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    return bool(address.is_loopback or address.is_private or address.is_unspecified)
