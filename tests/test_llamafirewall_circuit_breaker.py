from __future__ import annotations

import time

from app.clients.llamafirewall_client import LlamaFirewallConnectionError
from app.services.llamafirewall_service import (
    LlamaFirewallService,
)


class _FailingClient:
    def scan_prompt(self, **kwargs):
        raise LlamaFirewallConnectionError("sidecar unavailable")

    def health(self) -> dict:
        raise LlamaFirewallConnectionError("sidecar unavailable")

    def close(self) -> None:
        return None


def test_circuit_breaker_opens_after_bounded_failures():
    service = LlamaFirewallService(
        enabled=True,
        mode="enforce",
        base_url="https://lf.example",
        api_key="test",
        client=_FailingClient(),
    )
    results = [service.scan_prompt(prompt="hello") for _ in range(3)]
    assert all(result["status"] == "error" for result in results)
    assert service._breaker.open_until > time.monotonic()
    fourth = service.scan_prompt(prompt="hello")
    assert fourth["failure_reason"] == "llamafirewall_unavailable"


def test_circuit_breaker_resets_after_success():
    service = LlamaFirewallService(
        enabled=True,
        mode="enforce",
        base_url="https://lf.example",
        api_key="test",
        client=_FailingClient(),
    )
    service._breaker.record_failure()
    service._breaker.record_success()
    assert service._breaker.consecutive_failures == 0
    assert service._breaker.open_until == 0.0
