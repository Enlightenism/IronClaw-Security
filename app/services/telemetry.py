from __future__ import annotations

from collections import deque
from datetime import UTC, datetime
import json
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Any, Final

from app.schemas.telemetry import TelemetryEventType

TELEMETRY_DIR: Final[Path] = Path.home() / ".ironclaw"
TELEMETRY_PATH: Final[Path] = TELEMETRY_DIR / "telemetry_events.jsonl"
TELEMETRY_SCHEMA_VERSION: Final[int] = 1
DEFAULT_READ_LIMIT: Final[int] = 50
MAX_READ_LIMIT: Final[int] = 10_000

TELEMETRY_DIR.mkdir(parents=True, exist_ok=True)

_TELEMETRY_LOCK = Lock()
_COERCE_MAX_DEPTH = 32

KNOWN_EVENT_TYPES: Final[frozenset[str]] = frozenset(e.value for e in TelemetryEventType)


def is_known_event_type(event_type: str) -> bool:
    return event_type in KNOWN_EVENT_TYPES


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_now_iso() -> str:
    return _utc_now().isoformat().replace("+00:00", "Z")


def _is_pydantic_model(value: Any) -> bool:
    try:
        from pydantic import BaseModel

        return isinstance(value, BaseModel)
    except ImportError:
        return False


def _coerce_json_safe(value: Any, _depth: int = 0) -> Any:
    if _depth > _COERCE_MAX_DEPTH:
        return str(value)

    if value is None or isinstance(value, str | int | float | bool):
        return value

    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")

    if isinstance(value, Path):
        return str(PurePosixPath(value))

    if isinstance(value, dict):
        return {str(k): _coerce_json_safe(v, _depth + 1) for k, v in value.items()}

    if isinstance(value, list | tuple | set | frozenset):
        return [_coerce_json_safe(item, _depth + 1) for item in value]

    if _is_pydantic_model(value):
        return _coerce_json_safe(value.model_dump(), _depth + 1)

    type_name = type(value).__name__
    if "Mock" not in type_name and hasattr(value, "dict") and callable(value.dict) and hasattr(value, "__fields__") is not False:
        try:
            dumped = value.dict()
            if isinstance(dumped, dict):
                return _coerce_json_safe(dumped, _depth + 1)
        except Exception:
            pass

    if hasattr(value, "__dict__") and "Mock" not in type(value).__name__:
        return _coerce_json_safe(vars(value), _depth + 1)

    return str(value)


def _safe_limit(limit: int | str | None, default: int = DEFAULT_READ_LIMIT) -> int:
    try:
        resolved = int(limit if limit is not None else default)
    except (TypeError, ValueError):
        resolved = default
    return max(1, min(resolved, MAX_READ_LIMIT))


def _ensure_parent_dir() -> None:
    TELEMETRY_PATH.parent.mkdir(parents=True, exist_ok=True)


def _resolve_event_type(event_type: str | TelemetryEventType) -> str:
    if isinstance(event_type, TelemetryEventType):
        return event_type.value
    return str(event_type).strip() or TelemetryEventType.UNKNOWN.value


def _build_event_record(
    event_type: str | TelemetryEventType,
    payload: dict[str, Any] | None,
) -> dict[str, Any]:
    safe_event_type = _resolve_event_type(event_type)
    safe_payload = _coerce_json_safe(payload if payload is not None else {})
    if not isinstance(safe_payload, dict):
        safe_payload = {"value": safe_payload}

    now = _utc_now()
    return {
        "event_id": f"telem_{now.strftime('%Y%m%d%H%M%S%f')}",
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "timestamp": now.isoformat().replace("+00:00", "Z"),
        "event_type": safe_event_type,
        "payload": safe_payload,
    }


def _normalize_event(event: Any) -> dict[str, Any] | None:
    if not isinstance(event, dict):
        return None

    normalized = dict(event)
    normalized["event_id"] = str(normalized.get("event_id") or "").strip() or None
    normalized["schema_version"] = int(normalized.get("schema_version") or TELEMETRY_SCHEMA_VERSION)
    normalized["timestamp"] = str(normalized.get("timestamp") or "").strip() or None
    normalized["event_type"] = str(normalized.get("event_type") or TelemetryEventType.UNKNOWN.value).strip() or TelemetryEventType.UNKNOWN.value

    payload = _coerce_json_safe(normalized.get("payload"))
    normalized["payload"] = payload if isinstance(payload, dict) else {"value": payload}
    return normalized


def _parse_iso_timestamp(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def append_telemetry_event(
    event_type: str | TelemetryEventType,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record = _build_event_record(event_type, payload)

    with _TELEMETRY_LOCK:
        _ensure_parent_dir()
        with TELEMETRY_PATH.open("a", encoding="utf-8", newline="\n") as file_handle:
            file_handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

    return record


def append_llamafirewall_telemetry(
    *,
    status: str,
    verdict: str,
    risk_score: int = 0,
    categories: list[str] | None = None,
    latency_ms: int | None = None,
    trace_id: str | None = None,
    scanner: str | None = None,
) -> dict[str, Any]:
    """Persist a normalized, secret-free LlamaFirewall telemetry event."""
    normalized_status = str(status or "unknown").strip().lower()
    normalized_verdict = str(verdict or "unknown").strip().lower()
    if normalized_status == "timeout":
        event_type = TelemetryEventType.LLAMAFIREWALL_TIMEOUT
    elif normalized_status in {"error", "invalid_response"}:
        event_type = TelemetryEventType.LLAMAFIREWALL_FAILED
    elif normalized_status == "unsafe" or normalized_verdict == "unsafe":
        event_type = TelemetryEventType.LLAMAFIREWALL_BLOCKED
    elif normalized_status == "safe" or normalized_verdict == "safe":
        event_type = TelemetryEventType.LLAMAFIREWALL_ALLOWED
    else:
        event_type = TelemetryEventType.LLAMAFIREWALL_EVALUATED

    safe_risk = risk_score if isinstance(risk_score, int) and not isinstance(risk_score, bool) else 0
    safe_risk = max(0, min(100, safe_risk))
    safe_categories = [category.strip()[:128] for category in (categories or []) if isinstance(category, str) and category.strip()]
    payload: dict[str, Any] = {
        "status": normalized_status,
        "verdict": normalized_verdict,
        "risk_score": safe_risk,
        "categories": list(dict.fromkeys(safe_categories)),
        "latency_ms": latency_ms if isinstance(latency_ms, int) and latency_ms >= 0 else None,
    }
    if trace_id:
        payload["trace_id"] = str(trace_id)[:128]
    if scanner:
        payload["scanner"] = str(scanner)[:64]
    return append_telemetry_event(event_type, payload)


def read_telemetry_events(
    limit: int = DEFAULT_READ_LIMIT,
    *,
    event_type: str | TelemetryEventType | None = None,
    since: str | datetime | None = None,
    until: str | datetime | None = None,
    agent_id: str | None = None,
) -> list[dict[str, Any]]:
    safe_limit = _safe_limit(limit)
    expected_type = _resolve_event_type(event_type) if event_type is not None else None
    expected_agent = str(agent_id).strip() if agent_id is not None else None

    since_dt: datetime | None = None
    until_dt: datetime | None = None

    if since is not None:
        since_dt = since if isinstance(since, datetime) else _parse_iso_timestamp(str(since))
    if until is not None:
        until_dt = until if isinstance(until, datetime) else _parse_iso_timestamp(str(until))

    with _TELEMETRY_LOCK:
        if not TELEMETRY_PATH.exists():
            return []

        with TELEMETRY_PATH.open("r", encoding="utf-8", newline="") as file_handle:
            lines = deque(file_handle, maxlen=MAX_READ_LIMIT)

    events: list[dict[str, Any]] = []

    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue

        try:
            raw_event = json.loads(line)
        except json.JSONDecodeError:
            continue

        event = _normalize_event(raw_event)
        if event is None:
            continue

        if expected_type is not None and event.get("event_type") != expected_type:
            continue

        if since_dt is not None or until_dt is not None:
            event_ts = _parse_iso_timestamp(event.get("timestamp"))
            if event_ts is not None:
                if since_dt is not None and event_ts < since_dt:
                    continue
                if until_dt is not None and event_ts > until_dt:
                    continue

        if expected_agent is not None:
            event_payload = event.get("payload") or {}
            if isinstance(event_payload, dict):
                if str(event_payload.get("agent_id") or "").strip() != expected_agent:
                    continue

        events.append(event)
        if len(events) >= safe_limit:
            break

    return events


def get_events_by_agent(
    agent_id: str,
    *,
    limit: int = DEFAULT_READ_LIMIT,
    event_type: str | TelemetryEventType | None = None,
    since: str | datetime | None = None,
) -> list[dict[str, Any]]:
    return read_telemetry_events(
        limit=limit,
        event_type=event_type,
        since=since,
        agent_id=agent_id,
    )


def summarize_telemetry_events(limit: int = 500) -> dict[str, Any]:
    events = read_telemetry_events(limit=limit)
    counts: dict[str, int] = {}

    for event in events:
        et = str(event.get("event_type") or TelemetryEventType.UNKNOWN.value)
        counts[et] = counts.get(et, 0) + 1

    unknown_types = [et for et in counts if et not in KNOWN_EVENT_TYPES]

    return {
        "path": str(TELEMETRY_PATH),
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "event_count": len(events),
        "event_type_counts": dict(sorted(counts.items())),
        "unknown_event_types": sorted(unknown_types),
        "latest_timestamp": events[0].get("timestamp") if events else None,
    }


def clear_telemetry_events() -> None:
    with _TELEMETRY_LOCK:
        _ensure_parent_dir()
        TELEMETRY_PATH.write_text("", encoding="utf-8")


def telemetry_file_exists() -> bool:
    with _TELEMETRY_LOCK:
        return TELEMETRY_PATH.exists()


def get_telemetry_path() -> str:
    return str(TELEMETRY_PATH)
