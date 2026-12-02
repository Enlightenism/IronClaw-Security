from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_sandbox_startup_error_names_missing_render_scanner() -> None:
    from app.main import _sandbox_startup_block_message

    message = _sandbox_startup_block_message({"reason": "sandbox_scanner_not_ready"})

    assert "Render-native sandbox scanner" in message


def test_broker_url_normalization_is_compatibility_noop() -> None:
    from app.services.sandbox_broker_client import normalize_broker_url

    assert normalize_broker_url("https://broker.internal.example:8443") is None
    assert normalize_broker_url("ftp://broker.internal.example") is None
    assert normalize_broker_url("https://user:password@broker.internal.example") is None
    assert normalize_broker_url("https://broker.internal.example/health?token=secret") is None


def test_compose_has_no_sandbox_broker_service_or_url() -> None:
    compose = (PROJECT_ROOT / "compose.yaml").read_text(encoding="utf-8")

    assert "sandbox-broker:" not in compose
    assert "/var/run/docker.sock:/var/run/docker.sock" not in compose
    assert 'network_mode: "service:sandbox-broker"' not in compose
    assert "SANDBOX_BROKER_URL" not in compose
    assert "SANDBOX_BROKER_TOKEN" not in compose


def test_app_dockerfile_contains_sandbox_security_package() -> None:
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "docker.io" in dockerfile
    assert "prompt-guard-86m" in dockerfile
    assert "sandbox_broker" in dockerfile


def test_render_blueprint_pins_supported_runtime_without_broker() -> None:
    render = (PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8")

    assert "runtime: docker" in render
    assert "dockerfilePath: ./Dockerfile" in render
    assert "healthCheckPath: /health/readiness" in render
    assert "PYTHON_VERSION" not in render
    assert "SANDBOX_BROKER_URL" not in render
    assert "SANDBOX_BROKER_TOKEN" not in render
    assert "SANDBOX_BROKER_STARTUP_GRACE_SECONDS" not in render


def test_deployment_python_and_healthcheck_configuration_is_compatible() -> None:
    python_version = (PROJECT_ROOT / ".python-version").read_text(encoding="utf-8").strip()
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    render = (PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8")

    assert python_version == "3.12.10"
    assert "python:3.12-slim" in dockerfile
    assert "/health/readiness" in dockerfile
    assert "healthCheckPath: /health/readiness" in render
