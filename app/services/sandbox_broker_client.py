"""In-process Render-native client for the isolated analysis scanner."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
import math
import multiprocessing
import os
import threading
import time
from typing import Any
import uuid

from sandbox_broker import scanner

EXECUTOR = "render_isolated_analysis"
DEFAULT_SCAN_DEADLINE_SECONDS = 10.0
MAX_SCAN_DEADLINE_SECONDS = 300.0
MIN_SCAN_DEADLINE_SECONDS = 0.1
MAX_CONCURRENT_SCANS = 4
MAX_QUEUE_SIZE = 4
QUEUE_WAIT_SECONDS = 0.25
HEALTH_CACHE_SECONDS = 5.0

_scan_executor = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_SCANS,
    thread_name_prefix="ironclaw-render-scan",
)
_scan_queue_slots = threading.BoundedSemaphore(MAX_QUEUE_SIZE)
_scan_pool: Any = None
_scan_pool_lock = threading.Lock()

_health_lock = threading.Lock()
_health_cache: dict[str, Any] | None = None
_health_cache_expires_at = 0.0


class _ScanDeadlineExceeded(Exception):
    pass


class _ScanWorkerFailed(Exception):
    pass


def normalize_broker_url(value: str) -> None:
    """Deprecated compatibility shim; broker URLs are no longer used."""
    del value
    return None


_BLOCK_DETAILS: dict[str, tuple[str, str, str]] = {
    "scan_deadline_exceeded": (
        "suspicious_scan",
        "critical",
        "The scan did not finish within the deadline, so the content was withheld as a precaution.",
    ),
    "scan_queue_full": (
        "suspicious_scan",
        "critical",
        "The bounded scan queue was full, so the content was withheld as a precaution.",
    ),
    "scan_worker_failed": (
        "suspicious_scan",
        "critical",
        "The scan worker failed before producing a result, so the content was withheld as a precaution.",
    ),
    "scan_internal_error": (
        "suspicious_scan",
        "critical",
        "An unexpected internal scan error occurred, so the content was withheld as a precaution.",
    ),
    "invalid_response": (
        "sandbox",
        "critical",
        "The scanner returned an invalid response, so the content was withheld as a precaution.",
    ),
    "invalid_request": (
        "sandbox",
        "critical",
        "The scan request was invalid, so the content was withheld as a precaution.",
    ),
}


def broker_block(reason: str) -> dict[str, Any]:
    category, severity, detail = _BLOCK_DETAILS.get(
        reason,
        (
            "sandbox",
            "critical",
            f"The scan was blocked because {reason}, so the content was withheld as a precaution.",
        ),
    )
    result: dict[str, Any] = {
        "verdict": "block",
        "status": "blocked",
        "executor": EXECUTOR,
        "reason": reason,
        "reasons": [
            {
                "code": reason,
                "category": category,
                "severity": severity,
                "detail": detail,
                "risk_delta": 70,
            }
        ],
        "risk_score": 100,
        "untrusted": True,
        "released_text": None,
        "scan_version": scanner.SCAN_VERSION,
        "analysis_stages": ["input_validation", "scan_completion"],
        "source": "unknown",
    }
    if reason == "scan_deadline_exceeded":
        result["possible_resource_exhaustion"] = True
    return result


def _configured_deadline() -> float:
    raw = os.environ.get("IRONCLAW_SCAN_DEADLINE_SECONDS")
    if raw is None:
        return DEFAULT_SCAN_DEADLINE_SECONDS
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_SCAN_DEADLINE_SECONDS
    if not math.isfinite(value):
        return DEFAULT_SCAN_DEADLINE_SECONDS
    if not MIN_SCAN_DEADLINE_SECONDS <= value <= MAX_SCAN_DEADLINE_SECONDS:
        return DEFAULT_SCAN_DEADLINE_SECONDS
    return value


def _effective_deadline(timeout_seconds: float) -> float:
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("invalid timeout_seconds")
    timeout = float(timeout_seconds)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("invalid timeout_seconds")
    return min(timeout, _configured_deadline())


def _extract_source(payload: dict[str, Any]) -> str:
    for key in ("source", "provenance"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "unknown"


def _scanner_process_entry(payload: dict[str, Any], source: str) -> dict[str, Any]:
    try:
        return {"ok": True, "result": scanner.evaluate_payload(payload, source=source)}
    except Exception:
        return {"ok": False, "reason": "scan_worker_failed"}


def _get_scan_pool() -> Any:
    global _scan_pool
    with _scan_pool_lock:
        if _scan_pool is None:
            context = multiprocessing.get_context("spawn")
            _scan_pool = context.Pool(
                processes=MAX_CONCURRENT_SCANS,
                maxtasksperchild=50,
            )
        return _scan_pool


def _reset_scan_pool() -> None:
    global _scan_pool
    with _scan_pool_lock:
        pool = _scan_pool
        _scan_pool = None
    if pool is None:
        return
    try:
        pool.terminate()
        pool.join()
    except Exception:
        pass


def _execute_scanner_worker(
    payload: dict[str, Any],
    source: str,
    worker_id: str,
    deadline_seconds: float,
) -> dict[str, Any]:
    del worker_id
    try:
        pool = _get_scan_pool()
        async_result = pool.apply_async(
            _scanner_process_entry,
            args=(payload, source),
        )
        message = async_result.get(timeout=deadline_seconds)
    except (TimeoutError, FutureTimeoutError):
        _reset_scan_pool()
        raise _ScanDeadlineExceeded from None
    except (BrokenPipeError, EOFError, OSError):
        _reset_scan_pool()
        raise _ScanWorkerFailed from None
    except Exception as exc:
        _reset_scan_pool()
        raise RuntimeError("scan_internal_error") from exc
    if not isinstance(message, dict):
        _reset_scan_pool()
        raise _ScanWorkerFailed
    if message.get("ok") is not True:
        raise _ScanWorkerFailed
    result = message.get("result")
    if not isinstance(result, dict):
        _reset_scan_pool()
        raise _ScanWorkerFailed
    return result


def _load_block_threshold() -> int:
    policy = scanner._load_policy()
    validated = scanner._validate_policy(policy)
    block_threshold = validated["block_threshold"]
    if isinstance(block_threshold, bool) or not isinstance(block_threshold, int):
        raise RuntimeError("invalid_response")
    if not 1 <= block_threshold <= 100:
        raise RuntimeError("invalid_response")
    return block_threshold


def _valid_reason(reason: Any) -> bool:
    if not isinstance(reason, dict):
        return isinstance(reason, str) and bool(reason.strip())
    code = reason.get("code")
    category = reason.get("category")
    severity = reason.get("severity")
    detail = reason.get("detail")
    if not isinstance(code, str) or not code.strip():
        return False
    if not isinstance(category, str) or not category.strip():
        return False
    if severity not in {"low", "medium", "high", "critical"}:
        return False
    if not isinstance(detail, str) or not detail.strip():
        return False
    risk_delta = reason.get("risk_delta")
    if risk_delta is not None:
        if isinstance(risk_delta, bool) or not isinstance(risk_delta, int):
            return False
        if not 0 <= risk_delta <= 100:
            return False
    return True


def _validate_scanner_result(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if not isinstance(data.get("reason"), str) or not data["reason"].strip():
        return False
    if data.get("status") not in {"completed", "blocked"}:
        return False
    if data.get("executor") != EXECUTOR:
        return False
    risk_score = data.get("risk_score")
    if isinstance(risk_score, bool) or not isinstance(risk_score, int):
        return False
    if not 0 <= risk_score <= 100:
        return False
    raw_reasons = data.get("reasons")
    if not isinstance(raw_reasons, list):
        return False
    if not all(_valid_reason(reason) for reason in raw_reasons):
        return False
    if not isinstance(data.get("scan_version"), str) or not data["scan_version"].strip():
        return False
    analysis_stages = data.get("analysis_stages")
    if not isinstance(analysis_stages, list) or not all(isinstance(stage, str) and stage.strip() for stage in analysis_stages):
        return False
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        return False

    verdict = data.get("verdict")
    untrusted = data.get("untrusted")
    released_text = data.get("released_text")
    if verdict == "allow":
        try:
            block_threshold = _load_block_threshold()
        except Exception:
            return False
        return data["status"] == "completed" and untrusted is False and not raw_reasons and risk_score < block_threshold and isinstance(released_text, str)
    if verdict == "block":
        return data["status"] == "blocked" and untrusted is True and bool(raw_reasons) and released_text is None
    return False


class SandboxBrokerClient:
    def __init__(
        self,
        broker_url: str | None = None,
        broker_token: str | None = None,
    ) -> None:
        del broker_url, broker_token

    def run(
        self,
        action_type: str,
        target: str,
        payload: dict[str, Any],
        *,
        timeout_seconds: float,
        read_only_fs: bool = True,
        network_enabled: bool = False,
    ) -> dict[str, Any]:
        del action_type, target, read_only_fs, network_enabled
        if not isinstance(payload, dict):
            return broker_block("invalid_request")
        try:
            deadline = _effective_deadline(timeout_seconds)
        except ValueError:
            return broker_block("invalid_request")

        source = _extract_source(payload)
        try:
            if not _scan_queue_slots.acquire(
                timeout=min(deadline, QUEUE_WAIT_SECONDS),
            ):
                return broker_block("scan_queue_full")
        except Exception:
            return broker_block("scan_queue_full")

        worker_id = uuid.uuid4().hex
        started_at = time.monotonic()
        try:
            future = _scan_executor.submit(
                _execute_scanner_worker,
                payload,
                source,
                worker_id,
                deadline,
            )
            elapsed = time.monotonic() - started_at
            remaining = max(0.001, deadline - elapsed)
            try:
                data = future.result(timeout=remaining)
            except FutureTimeoutError:
                _reset_scan_pool()
                return broker_block("scan_deadline_exceeded")
            except _ScanDeadlineExceeded:
                return broker_block("scan_deadline_exceeded")
            except _ScanWorkerFailed:
                return broker_block("scan_worker_failed")
            except RuntimeError as exc:
                if "scan_internal_error" in str(exc):
                    return broker_block("scan_internal_error")
                return broker_block("scan_worker_failed")
            except Exception:
                return broker_block("scan_internal_error")

            if not _validate_scanner_result(data):
                return broker_block("invalid_response")
            return data
        except Exception:
            return broker_block("scan_internal_error")
        finally:
            _scan_queue_slots.release()

    def health(self) -> dict[str, Any]:
        global _health_cache, _health_cache_expires_at
        now = time.monotonic()
        with _health_lock:
            if _health_cache is not None and now < _health_cache_expires_at:
                return dict(_health_cache)

        try:
            rules = scanner._load_rules()
            policy = scanner._validate_policy(scanner._load_policy())
            prompt_ready = scanner.prompt_guard_ready()
            reachable = bool(rules) and bool(policy) and prompt_ready
            data: dict[str, Any] = {
                "reachable": reachable,
                "reason": None if reachable else "sandbox_release_bundle_not_ready",
                "scanner_image": EXECUTOR,
                "scanner_version": scanner.SCAN_VERSION,
                "prompt_guard_model": "ready" if prompt_ready else "not_ready",
                "policy_snapshot": "ready",
            }
            if not rules:
                data["policy_snapshot"] = "not_ready"
        except Exception:
            data = {
                "reachable": False,
                "reason": "sandbox_health_check_failed",
                "scanner_image": EXECUTOR,
                "scanner_version": scanner.SCAN_VERSION,
                "prompt_guard_model": "not_ready",
                "policy_snapshot": "not_ready",
            }

        with _health_lock:
            _health_cache = dict(data)
            _health_cache_expires_at = time.monotonic() + HEALTH_CACHE_SECONDS
        return dict(data)
