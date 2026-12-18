from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, status
from pydantic import BaseModel

from app.orchestrator.policy_enforcer import build_policy_engine
from app.services.integration_registry import initialize_integration_registry

router = APIRouter(
    prefix="/integrations/health",
    tags=["integrations"],
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class IntegrationHealthResponse(BaseModel):
    status: str
    checked_at: str
    registry_count: int
    policy_mode: str
    integrations: list[dict[str, Any]]


@router.get(
    "",
    response_model=IntegrationHealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Return health status for all registered integrations",
    description=("Checks the integration registry and policy engine, returning a health summary for every registered integration alongside the active policy mode."),
)
async def integrations_health() -> IntegrationHealthResponse:
    registry = initialize_integration_registry()
    engine = build_policy_engine()

    records = registry.list_integrations() if hasattr(registry, "list_integrations") else []

    integrations: list[dict[str, Any]] = []
    for record in records:
        integration_id = getattr(record, "integration_id", None)
        platform = getattr(record, "platform", None)
        integration_status = getattr(record, "status", "unknown")
        health = getattr(record, "health", "unknown")

        if integration_id == "integration-llamafirewall" or str(platform).strip().lower() == "llamafirewall":
            try:
                from app.core.settings import get_settings
                from app.services.llamafirewall_service import get_llamafirewall_service

                settings = get_settings()
                if not settings.llamafirewall_enabled:
                    health = "disabled"
                    integration_status = "disabled"
                else:
                    live_health = get_llamafirewall_service().health()
                    raw_status = str(live_health.get("status") or "unavailable").lower()
                    if raw_status in {"ready", "healthy"} and live_health.get("reachable"):
                        health = "healthy"
                        integration_status = "active"
                    elif raw_status in {"dryrun"}:
                        health = "degraded"
                    elif raw_status in {"degraded", "invalid_configuration", "unavailable", "timeout"}:
                        health = "unavailable"
                        if settings.llamafirewall_required:
                            integration_status = "failed"
                    else:
                        health = "degraded"
            except Exception:
                health = "unavailable"

        integrations.append(
            {
                "integration_id": integration_id,
                "name": getattr(record, "name", None),
                "platform": platform,
                "status": integration_status,
                "health": health,
            }
        )

    return IntegrationHealthResponse(
        status="ok",
        checked_at=_utc_now(),
        registry_count=len(integrations),
        policy_mode=engine.mode,
        integrations=integrations,
    )
