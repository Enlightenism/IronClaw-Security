from __future__ import annotations

from collections.abc import Generator
import os
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

import app.api.stripe_webhooks as stripe_webhooks
from app.core.auth import AuthContext, require_auth_context
from app.core.billing import _reset_billing_registry_for_testing
import app.core.install_keys as _install_keys_module
from app.core.install_keys import InstallKeyRegistry
from app.core.rate_limit import rate_limiter as _rate_limiter
from app.core.settings import get_settings
import app.core.unit_wallet as _unit_wallet_module
from app.core.unit_wallet import UnitWalletRegistry
from app.main import app as _app
from app.services.audit_log_service import reset_audit_log
from app.services.llamafirewall_service import reset_llamafirewall_service
from app.supabaseclient import reset_supabase_client
from ironclaw_sdk.client import IronclawClient
from ironclaw_sdk.exceptions import IronclawAPIError, IronclawAuthError
from ironclaw_sdk.models import ScanRequest as SDKScanRequest
from ironclaw_sdk.models import ScanResponse as SDKScanResponse

# ---------------------------------------------------------------------------
# Test environment baseline
# ---------------------------------------------------------------------------

_TEST_ENV_DEFAULTS: dict[str, str] = {
    "IRONCLAW_PERSISTENCE_MODE": "memory",
    "ENVIRONMENT": "test",
    "IRONCLAW_API_KEY": "test-api-key",
    "API_KEY": "test-api-key",
    "AUTH_REQUIRED": "true",
    "IRONCLAW_RATE_LIMIT_ENABLED": "false",
    "ALLOWED_ORIGINS": "http://testserver",
    "CORS_ORIGINS": "http://testserver",
    "TRUSTED_HOSTS": "testserver,localhost,127.0.0.1",
    "SUPABASE_URL": "",
    "SUPABASE_SERVICE_ROLE_KEY": "",
    "SUPABASE_KEY": "",
    "SUPABASE_ANON_KEY": "",
    "CLAUDE_UPSTREAM_ALLOWED_HOSTS": "api.anthropic.com,upstream.example,upstream.test",
    "LLAMAFIREWALL_ENABLED": "false",
    "LLAMAFIREWALL_MODE": "enforce",
    "LLAMAFIREWALL_REQUIRED": "false",
    "LLAMAFIREWALL_BASE_URL": "",
    "LLAMAFIREWALL_API_KEY": "",
    "LLAMAFIREWALL_TIMEOUT_MS": "10000",
    "LLAMAFIREWALL_MAX_KB": "512",
    "LLAMAFIREWALL_FAIL_CLOSED": "true",
    "LLAMAFIREWALL_SCANNERS": "prompt_guard,agent_alignment,code_shield",
}

_TEST_SECRET_DEFAULTS: dict[str, str] = {
    "IRONCLAW_SECRET_KEY": "test-secret-key-32-chars-minimum!!",
    "JWT_SECRET": "test-jwt-secret-key-32-chars-min!",
}


_LLAMAFIREWALL_ENV_NAMES = tuple(
    dict.fromkeys(
        [
            *(key for key in _TEST_ENV_DEFAULTS if key.startswith("LLAMAFIREWALL_")),
            "LLAMAFIREWALL_SIDECAR_API_KEY",
        ],
    )
)
_LLAMAFIREWALL_ORIGINAL_ENV = {key: os.environ.get(key) for key in _LLAMAFIREWALL_ENV_NAMES}


def _seed_test_environment() -> None:
    for key, value in _TEST_ENV_DEFAULTS.items():
        os.environ[key] = value
    for key, value in _TEST_SECRET_DEFAULTS.items():
        os.environ[key] = value


_seed_test_environment()


def _reset_runtime_singletons() -> None:
    reset_supabase_client()
    stripe_webhooks.reset_processed_events()
    _install_keys_module._reset_install_key_registry_for_testing()

    wallet = UnitWalletRegistry()
    _unit_wallet_module._unit_wallet_registry = wallet

    _app.dependency_overrides.clear()
    get_settings.cache_clear()
    _app.state.settings = get_settings()


# ---------------------------------------------------------------------------
# Shared auth context used by all override fixtures
# ---------------------------------------------------------------------------

_TEST_AUTH_CONTEXT = AuthContext(
    api_key="test-api-key",
    principal_type="api_key",
    principal_id="test-principal",
    session_id=None,
    org_id="test-org",
    permissions=(),
    roles=(),
    authenticated=True,
    auth_source="test",
    auth_method="api_key",
)


def _override_require_auth_context() -> AuthContext:
    return _TEST_AUTH_CONTEXT


def _clear_auth_override() -> None:
    _app.dependency_overrides.pop(require_auth_context, None)


# ---------------------------------------------------------------------------
# Autouse fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function", autouse=True)
def isolate_in_memory_runtime_state() -> Generator[None, None, None]:
    _reset_runtime_singletons()
    yield
    _reset_runtime_singletons()


@pytest.fixture(scope="function", autouse=True)
def _isolate_llamafirewall_test_environment() -> Generator[None, None, None]:
    for key in _LLAMAFIREWALL_ENV_NAMES:
        os.environ[key] = _TEST_ENV_DEFAULTS.get(key, "")
    get_settings.cache_clear()
    reset_llamafirewall_service()
    yield
    for key, original in _LLAMAFIREWALL_ORIGINAL_ENV.items():
        if original is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = original
    get_settings.cache_clear()
    reset_llamafirewall_service()
    _app.state.settings = get_settings()


@pytest.fixture(scope="function", autouse=True)
def _reset_supabase_singleton() -> Generator[None, None, None]:
    reset_supabase_client()
    yield
    reset_supabase_client()


@pytest.fixture(scope="function", autouse=True)
def _refresh_app_settings() -> Generator[None, None, None]:
    get_settings.cache_clear()
    settings = get_settings()
    _app.state.settings = settings
    yield
    get_settings.cache_clear()
    _app.state.settings = get_settings()


@pytest.fixture(scope="function", autouse=True)
def _reset_unit_wallet_registry() -> Generator[None, None, None]:
    fresh = UnitWalletRegistry()
    _unit_wallet_module._unit_wallet_registry = fresh
    yield
    fresh2 = UnitWalletRegistry()
    _unit_wallet_module._unit_wallet_registry = fresh2


@pytest.fixture(scope="function", autouse=True)
def _reset_install_key_registry() -> Generator[None, None, None]:
    fresh = InstallKeyRegistry()
    fresh._loaded = True
    _install_keys_module._install_key_registry = fresh
    yield
    fresh2 = InstallKeyRegistry()
    fresh2._loaded = True
    _install_keys_module._install_key_registry = fresh2


@pytest.fixture(scope="function", autouse=True)
def _reset_billing_registry() -> Generator[None, None, None]:
    _reset_billing_registry_for_testing()
    yield
    _reset_billing_registry_for_testing()


@pytest.fixture(scope="function", autouse=True)
def _reset_dependency_overrides() -> Generator[None, None, None]:
    original = dict(_app.dependency_overrides)
    yield
    _app.dependency_overrides.clear()
    _app.dependency_overrides.update(original)


@pytest.fixture(scope="function", autouse=True)
def reset_audit_state() -> Generator[None, None, None]:
    reset_audit_log()
    yield
    reset_audit_log()


@pytest.fixture(scope="function", autouse=True)
def _reset_rate_limiter() -> Generator[None, None, None]:
    _rate_limiter.reset()
    yield
    _rate_limiter.reset()


# ---------------------------------------------------------------------------
# HTTP client fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def test_client(_refresh_app_settings: None) -> Generator[TestClient, None, None]:
    _app.dependency_overrides[require_auth_context] = _override_require_auth_context
    with TestClient(_app, raise_server_exceptions=True) as client:
        client.headers.update({"X-API-Key": os.environ["IRONCLAW_API_KEY"]})
        yield client
    _clear_auth_override()


# ---------------------------------------------------------------------------
# SDK client fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def sdk_client(_refresh_app_settings: None) -> Generator[IronclawClient, None, None]:
    _app.dependency_overrides[require_auth_context] = _override_require_auth_context
    with TestClient(_app, raise_server_exceptions=False) as tc:
        client = IronclawClient(
            api_key=os.environ["IRONCLAW_API_KEY"],
            base_url="http://testserver",
            connect_timeout=5.0,
            read_timeout=10.0,
        )

        def _patched_scan(request: SDKScanRequest) -> SDKScanResponse:
            resp = tc.post(
                "/scan/",
                content=request.model_dump_json(),
                headers={
                    "X-API-Key": os.environ["IRONCLAW_API_KEY"],
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            if resp.status_code in (401, 403):
                raise IronclawAuthError(status_code=resp.status_code, message=resp.text)
            if resp.status_code >= 400:
                raise IronclawAPIError(status_code=resp.status_code, body=resp.text)
            try:
                return SDKScanResponse.model_validate(resp.json())
            except Exception as exc:
                raise IronclawAPIError(status_code=resp.status_code, body=resp.text) from exc

        client.scan = _patched_scan
        yield client
    _clear_auth_override()


# ---------------------------------------------------------------------------
# Mock Supabase / hunt client fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def mock_hunt_client() -> MagicMock:
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.data = []

    query_builder = MagicMock()
    for method in (
        "select",
        "eq",
        "neq",
        "gte",
        "lte",
        "gt",
        "lt",
        "in_",
        "contains",
        "order",
        "range",
        "limit",
        "insert",
        "update",
        "upsert",
        "delete",
        "filter",
        "match",
        "not_",
        "or_",
    ):
        getattr(query_builder, method).return_value = query_builder
    query_builder.execute.return_value = mock_response
    mock_client.table.return_value = query_builder
    return mock_client
