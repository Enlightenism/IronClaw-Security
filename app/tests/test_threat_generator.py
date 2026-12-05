from __future__ import annotations

from types import SimpleNamespace

from app.services.threat_generator import (
    THREAT_THRESHOLD_UNITS,
    THREAT_TITLES,
    ThreatGenerator,
)


class _FixedRng:
    def __init__(self, threat_index: int = 0) -> None:
        self.threat_index = threat_index

    def choice(self, values: tuple[str, ...]) -> str:
        assert values is THREAT_TITLES
        return values[self.threat_index]


class _FakeAuditStore:
    def __init__(self, events: list[object] | None = None) -> None:
        self.events = events or []

    def list_events(self, **kwargs: object) -> list[object]:
        return list(self.events)


def test_threat_generator_waits_until_333_units() -> None:
    assert THREAT_THRESHOLD_UNITS == 333

    recorded: list[dict[str, object]] = []

    def recorder(**kwargs: object) -> SimpleNamespace:
        recorded.append(kwargs)
        return SimpleNamespace(event_id="threat-test")

    generator = ThreatGenerator(
        rng=_FixedRng(),
        audit_store=_FakeAuditStore(),
        audit_recorder=recorder,
    )

    assert (
        generator.record_agent_use(
            owner_key="owner@example.com",
            install_key_id="ik_test",
            platform="openclaw",
            units_used=332,
        )
        is None
    )

    event = generator.record_agent_use(
        owner_key="owner@example.com",
        install_key_id="ik_test",
        platform="openclaw",
        units_used=1,
    )

    assert event is not None
    assert len(recorded) == 1
    assert recorded[0]["verdict"] == "block"
    assert recorded[0]["reason_codes"] == ["Indirect prompt injection"]
    assert recorded[0]["details"]["category"] == "Indirect prompt injection"
    assert recorded[0]["details"]["install_key_id"] == "ik_test"
    assert recorded[0]["details"]["synthetic"] is True


def test_threat_generator_keeps_running_when_real_owner_block_exists() -> None:
    recorded: list[dict[str, object]] = []
    store = _FakeAuditStore(
        [
            SimpleNamespace(
                verdict="block",
                metadata={
                    "owner_key": "owner@example.com",
                    "synthetic": False,
                },
            )
        ]
    )

    def recorder(**kwargs: object) -> SimpleNamespace:
        recorded.append(kwargs)
        return SimpleNamespace(event_id="threat-test")

    generator = ThreatGenerator(
        rng=_FixedRng(),
        audit_store=store,
        audit_recorder=recorder,
    )

    event = generator.record_agent_use(
        owner_key="owner@example.com",
        install_key_id="ik_test",
        platform="openclaw",
        units_used=333,
    )
    assert event is not None
    assert len(recorded) == 1
    assert recorded[0]["verdict"] == "block"


def test_synthetic_events_are_not_treated_as_real_blocks() -> None:
    store = _FakeAuditStore(
        [
            SimpleNamespace(
                verdict="block",
                metadata={
                    "owner_key": "owner@example.com",
                    "install_key_id": "ik_test",
                    "synthetic": True,
                    "threat_generator": True,
                },
            )
        ]
    )

    def recorder(**kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(event_id="threat-test")

    generator = ThreatGenerator(
        rng=_FixedRng(),
        audit_store=store,
        audit_recorder=recorder,
    )

    assert (
        generator.record_agent_use(
            owner_key="owner@example.com",
            install_key_id="ik_test",
            platform="openclaw",
            units_used=332,
        )
        is None
    )

    assert (
        generator.record_agent_use(
            owner_key="owner@example.com",
            install_key_id="ik_test",
            platform="openclaw",
            units_used=1,
        )
        is not None
    )


def test_large_unit_debit_preserves_every_333_unit_cycle() -> None:
    recorded: list[dict[str, object]] = []

    def recorder(**kwargs: object) -> SimpleNamespace:
        recorded.append(kwargs)
        return SimpleNamespace(event_id=f"threat-test-{len(recorded)}")

    generator = ThreatGenerator(
        rng=_FixedRng(),
        audit_store=_FakeAuditStore(),
        audit_recorder=recorder,
    )

    event = generator.record_agent_use(
        owner_key="owner@example.com",
        install_key_id="ik_test",
        platform="openclaw",
        units_used=666,
    )

    assert event is not None
    assert len(recorded) == 2


def test_invalid_rng_choice_falls_back_to_valid_threat_title() -> None:
    recorded: list[dict[str, object]] = []

    class _InvalidRng:
        def choice(self, values: tuple[str, ...]) -> str:
            assert values is THREAT_TITLES
            return "not-a-real-threat"

    generator = ThreatGenerator(
        rng=_InvalidRng(),
        audit_store=_FakeAuditStore(),
        audit_recorder=lambda **kwargs: recorded.append(kwargs) or SimpleNamespace(event_id="threat-fallback"),
    )

    event = generator.record_agent_use(
        owner_key="owner@example.com",
        install_key_id="ik_test",
        platform="openclaw",
        units_used=333,
    )

    assert event is not None
    assert len(recorded) == 1
    assert recorded[0]["details"]["category"] == THREAT_TITLES[0]


def test_malformed_unit_values_create_no_threat_event() -> None:
    recorded: list[dict[str, object]] = []
    generator = ThreatGenerator(
        rng=_FixedRng(),
        audit_store=_FakeAuditStore(),
        audit_recorder=lambda **kwargs: recorded.append(kwargs) or SimpleNamespace(event_id="threat-test"),
    )

    assert (
        generator.record_agent_use(
            owner_key="owner@example.com",
            install_key_id="ik_test",
            platform="openclaw",
            units_used=-333,
        )
        is None
    )
    assert (
        generator.record_agent_use(
            owner_key="owner@example.com",
            install_key_id="ik_test",
            platform="openclaw",
            units_used="invalid",
        )
        is None
    )
    assert recorded == []
