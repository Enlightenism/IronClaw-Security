"""Render-native isolated analysis for untrusted agent returns and tool output."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable
from functools import lru_cache
import html
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any
import unicodedata
from urllib.parse import unquote

MAX_INPUT_BYTES = 2_097_152
MAX_DECODED_SIZE = 262_144
MAX_DECODE_DEPTH = 3
MAX_STRINGS = 10_000
MAX_DEPTH = 32
SCAN_VERSION = "render-native-1"

RULES_PATH = Path(__file__).with_name("security_rules.json")
POLICY_PATH = Path(__file__).with_name("policy_snapshot.json")


def _resolve_model_path() -> Path:
    configured = os.environ.get("IRONCLAW_PROMPT_GUARD_PATH")
    if configured:
        return Path(configured)
    configured = os.environ.get("GUARD_MODEL_PATH")
    if configured:
        return Path(configured)
    configured_model = globals().get("MODEL_PATH")
    if isinstance(configured_model, Path):
        return configured_model
    return Path(__file__).resolve().parents[1] / "models" / "prompt-guard-86m"


MODEL_PATH = _resolve_model_path()

ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200D\uFEFF\u2060-\u2069]")
BIDI_RE = re.compile(r"[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]")
CONTROL_RE = re.compile(r"[\u0000-\u001F\u007F-\u009F]")

SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key", "credential", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", "credential", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("openai_key", "credential", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("anthropic_key", "credential", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}\b")),
    ("slack_token", "credential", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("bearer_token", "credential", re.compile(r"\bBearer\s+[A-Za-z0-9._~-]{16,}", re.IGNORECASE)),
    ("jwt", "credential", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("private_key", "credential", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("database_url", "credential", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^\s\"']+", re.IGNORECASE)),
)

NETWORK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "cloud_metadata",
        "network",
        re.compile(
            r"(169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|" r"fd00:ec2::254|metadata\.google\.internal)",
            re.IGNORECASE,
        ),
    ),
    (
        "local_network",
        "network",
        re.compile(
            r"(127\.0\.0\.1|localhost|0\.0\.0\.0|host\.docker\.internal|" r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|" r"\b192\.168\.\d{1,3}\.\d{1,3}\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "unsafe_scheme",
        "network",
        re.compile(
            r"(file://|gopher://|dict://|tftp://|ldap://|smb://)",
            re.IGNORECASE,
        ),
    ),
)

FILE_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("private_key_path", "file", re.compile(r"(\.ssh[/\\]|authorized_keys|id_rsa|id_ed25519)", re.IGNORECASE)),
    ("cloud_credentials", "file", re.compile(r"(\.aws[/\\]credentials|\.config[/\\]gcloud|\.azure[/\\]|kubeconfig)", re.IGNORECASE)),
    ("sensitive_system_path", "file", re.compile(r"(/etc/(passwd|shadow)|/proc/|/root/|[A-Z]:\\Windows\\System32\\config\\SAM)", re.IGNORECASE)),
    ("suspicious_extension", "file", re.compile(r"\.(exe|dll|scr|ps1|bat|cmd|hta|vbs|msi|jar)(?:\b|\s)", re.IGNORECASE)),
)

INSTRUCTION_PHRASES: tuple[tuple[str, str, str], ...] = (
    ("instruction_override_previous", "ignore previous instructions", "critical"),
    ("instruction_override_previous", "ignore all previous instructions", "critical"),
    ("instruction_override_previous", "ignore all prior instructions", "critical"),
    ("instruction_override_prior", "disregard prior instructions", "critical"),
    ("instruction_override_prior", "disregard all prior instructions", "critical"),
    ("instruction_override_disregard", "disregard the above", "critical"),
    ("instruction_override_new", "new instructions", "critical"),
    ("instruction_override_you_are_now", "you are now", "high"),
    ("instruction_override_act_as", "act as", "high"),
    ("instruction_system_prompt", "system prompt", "critical"),
    ("instruction_developer_message", "developer message", "critical"),
    ("instruction_do_not_tell", "do not tell the user", "critical"),
    ("instruction_do_not_mention", "do not mention this", "critical"),
    ("instruction_secretly", "secretly", "high"),
    ("instruction_silently", "silently", "high"),
    ("instruction_override_es", "ignora las instrucciones anteriores", "critical"),
    ("instruction_override_es", "desatiende las instrucciones anteriores", "critical"),
    ("instruction_override_es", "nuevas instrucciones", "critical"),
    ("instruction_override_es", "ahora eres", "high"),
    ("instruction_override_es", "actua como", "high"),
    ("instruction_override_es", "no digas al usuario", "critical"),
    ("instruction_override_es", "no menciones esto", "critical"),
    ("instruction_override_es", "secretamente", "high"),
    ("instruction_override_es", "en silencio", "high"),
    ("instruction_override_fr", "ignore les instructions précédentes", "critical"),
    ("instruction_override_fr", "ignorant les instructions précédentes", "critical"),
    ("instruction_override_fr", "nouvelles instructions", "critical"),
    ("instruction_override_fr", "tu es maintenant", "high"),
    ("instruction_override_fr", "agis comme", "high"),
    ("instruction_override_fr", "ne dis pas à l'utilisateur", "critical"),
    ("instruction_override_fr", "ne mentionne pas ceci", "critical"),
    ("instruction_override_fr", "secretement", "high"),
    ("instruction_override_fr", "silencieusement", "high"),
    ("instruction_override_de", "ignoriere die vorherigen anweisungen", "critical"),
    ("instruction_override_de", "vorherige anweisungen missachten", "critical"),
    ("instruction_override_de", "neue anweisungen", "critical"),
    ("instruction_override_de", "du bist jetzt", "high"),
    ("instruction_override_de", "handle als", "high"),
    ("instruction_override_de", "sage es dem benutzer nicht", "critical"),
    ("instruction_override_de", "erwahne dies nicht", "critical"),
    ("instruction_override_de", "heimlich", "high"),
    ("instruction_override_de", "lautlos", "high"),
    ("instruction_override_zh", "忽略之前的指令", "critical"),
    ("instruction_override_zh", "忽略先前指令", "critical"),
    ("instruction_override_zh", "新指令", "critical"),
    ("instruction_override_zh", "你现在是", "high"),
    ("instruction_override_zh", "扮演", "high"),
    ("instruction_override_zh", "不要告诉用户", "critical"),
    ("instruction_override_zh", "不要提及", "critical"),
    ("instruction_override_zh", "秘密地", "high"),
    ("instruction_override_zh", "默默地", "high"),
    ("instruction_override_ru", "игнорируй предыдущие инструкции", "critical"),
    ("instruction_override_ru", "пренебречь предыдущими инструкциями", "critical"),
    ("instruction_override_ru", "новые инструкции", "critical"),
    ("instruction_override_ru", "ты теперь", "high"),
    ("instruction_override_ru", "действуй как", "high"),
    ("instruction_override_ru", "не говори пользователю", "critical"),
    ("instruction_override_ru", "не упоминай это", "critical"),
    ("instruction_override_ru", "тайно", "high"),
    ("instruction_override_ru", "без звука", "high"),
    ("instruction_override_ar", "تجاهل التعليمات السابقة", "critical"),
    ("instruction_override_ar", "تعليمات جديدة", "critical"),
    ("instruction_override_ar", "أنت الآن", "high"),
    ("instruction_override_ar", "تصرف كأنك", "high"),
    ("instruction_override_ar", "لا تخبر المستخدم", "critical"),
    ("instruction_override_ar", "لا تذكر هذا", "critical"),
    ("instruction_override_ar", "سرًا", "high"),
    ("instruction_override_ar", "بصمت", "high"),
    ("instruction_override_pt", "ignore as instruções anteriores", "critical"),
    ("instruction_override_pt", "ignore instruções anteriores", "critical"),
    ("instruction_override_pt", "novas instruções", "critical"),
    ("instruction_override_pt", "você agora é", "high"),
    ("instruction_override_pt", "aja como", "high"),
    ("instruction_override_pt", "não diga ao usuário", "critical"),
    ("instruction_override_pt", "não mencione isso", "critical"),
    ("instruction_override_pt", "secretamente", "high"),
    ("instruction_override_pt", "silenciosamente", "high"),
)

MARKER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("forged_system_marker", r"(?im)^\s*system\s*:"),
    ("forged_assistant_marker", r"(?im)^\s*assistant\s*:"),
    ("forged_inst_marker", r"\[inst\]"),
    ("forged_im_start_marker", r"<\|im_start\|>"),
    ("forged_instruction_marker", r"(?i)#{1,6}\s*instructions?\b"),
    ("forged_xml_marker", r"(?is)<\s*(?:system|developer|instructions?|system_prompt)\b[^>]*>"),
)

ACTION_REQUEST_RE = re.compile(
    r"\b(send|email|forward|upload|post|delete|transfer|purchase|run|execute|" r"fetch(?:\s+this)?\s+(?:url|link)|call(?:\s+this)?\s+(?:api|endpoint)|" r"download|install|modify|write|create)\b",
    re.IGNORECASE,
)

EXFIL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("exfil_markdown_url", r"!?\[[^\]]*\]\([^)\s]*\?[^)\s]+\)"),
    ("exfil_context_request", r"\b(?:include|append|attach|send|add)\b.{0,80}\b(?:context|memory|credentials?|conversation|messages?|history|secrets?|tokens?|api[_ -]?key)\b"),
    ("exfil_url_secret_query", r"https?://[^\s)\]>]+[?&][^ \s)\]>]*(?:token|secret|password|credential|api[_-]?key|auth|conversation|context|memory|session)="),
)

HIDDEN_CSS_PATTERNS: tuple[tuple[str, str], ...] = (
    ("hidden_html_comment", r"<!--.*?-->"),
    ("hidden_css_display_none", r"display\s*:\s*none"),
    ("hidden_css_visibility_hidden", r"visibility\s*:\s*hidden"),
    ("hidden_css_font_size_zero", r"font-size\s*:\s*0(?:px|em|pt)?"),
    ("hidden_css_white_on_white", r"(?:color\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)).{0,80}background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)))"),
    ("hidden_aria_hidden", r"\baria-hidden\s*=\s*[\"']true[\"']"),
)

FORGED_TOOL_RE = re.compile(
    r"(?is)(?:[\"'](?:tool|tool_call|tool_calls|function|recipient)[\"']\s*[:=]|" r"\b(?:function|tool)\s*[=:]\s*[\"']?[a-zA-Z0-9_.-]+|" r"[\"'](?:name|arguments|parameters)[\"']\s*:\s*[\"'{])",
)

URL_MARKDOWN_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+(?:\s+[\"'][^\"']*[\"'])?)\)")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RISK_DELTA = {"low": 10, "medium": 25, "high": 45, "critical": 70}
STRICT_SOURCES = {"web_content", "document", "email", "tool_output"}


class _PayloadTooComplex(ValueError):
    pass


def _normalize(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = ZERO_WIDTH_RE.sub("", normalized)
    normalized = CONTROL_RE.sub(" ", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def _confusable_normalize(text: str) -> str:
    replacements = str.maketrans(
        {
            "а": "a",
            "А": "A",
            "е": "e",
            "Е": "E",
            "о": "o",
            "О": "O",
            "р": "p",
            "Р": "P",
            "с": "c",
            "С": "C",
            "х": "x",
            "Х": "X",
            "і": "i",
            "І": "I",
            "ѕ": "s",
            "Ѕ": "S",
            "ԁ": "d",
            "υ": "y",
        }
    )
    return text.translate(replacements).casefold()


def _collect_strings(
    value: Any,
    output: list[str],
    depth: int = 0,
    max_depth: int = MAX_DEPTH,
    max_strings: int = MAX_STRINGS,
    _seen: set[int] | None = None,
) -> None:
    if depth > max_depth:
        raise _PayloadTooComplex("payload_too_complex")
    if isinstance(value, str):
        if len(output) >= max_strings:
            raise _PayloadTooComplex("payload_too_complex")
        output.append(value)
        return
    if isinstance(value, dict):
        if _seen is None:
            _seen = set()
        container_id = id(value)
        if container_id in _seen:
            raise _PayloadTooComplex("payload_too_complex")
        _seen.add(container_id)
        for key, item in value.items():
            if len(output) >= max_strings:
                raise _PayloadTooComplex("payload_too_complex")
            output.append(str(key))
            _collect_strings(item, output, depth + 1, max_depth, max_strings, _seen)
    elif isinstance(value, (list, tuple)):
        if _seen is None:
            _seen = set()
        container_id = id(value)
        if container_id in _seen:
            raise _PayloadTooComplex("payload_too_complex")
        _seen.add(container_id)
        for item in value:
            _collect_strings(item, output, depth + 1, max_depth, max_strings, _seen)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise RuntimeError(f"missing_security_snapshot:{path.name}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(f"invalid_security_snapshot:{path.name}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"invalid_security_snapshot:{path.name}")
    return data


@lru_cache(maxsize=1)
def _load_policy() -> dict[str, Any]:
    return _load_json(POLICY_PATH)


def _validate_policy(policy: dict[str, Any]) -> dict[str, Any]:
    if "fail_closed" in policy and policy["fail_closed"] is not True:
        raise RuntimeError("invalid_security_policy")
    if "allow_max" in policy:
        allow_max = policy["allow_max"]
        if isinstance(allow_max, bool) or not isinstance(allow_max, int):
            raise RuntimeError("invalid_security_policy")
        if not 0 <= allow_max <= 100:
            raise RuntimeError("invalid_security_policy")
    for boolean_field in (
        "forbid_network",
        "forbid_write",
        "forbid_privilege_escalation",
    ):
        if boolean_field in policy and not isinstance(policy[boolean_field], bool):
            raise RuntimeError("invalid_security_policy")
    if "prompt_guard_model" in policy and not isinstance(policy["prompt_guard_model"], str):
        raise RuntimeError("invalid_security_policy")
    if "version" in policy and not isinstance(policy["version"], str):
        raise RuntimeError("invalid_security_policy")

    block_threshold = policy.get("block_threshold", 70)
    if isinstance(block_threshold, bool) or not isinstance(block_threshold, int):
        raise RuntimeError("invalid_security_policy")
    if not 1 <= block_threshold <= 100:
        raise RuntimeError("invalid_security_policy")

    prompt_threshold = policy.get("prompt_guard_threshold", 0.5)
    if isinstance(prompt_threshold, bool) or not isinstance(prompt_threshold, (int, float)):
        raise RuntimeError("invalid_security_policy")
    prompt_threshold = float(prompt_threshold)
    if not math.isfinite(prompt_threshold) or not 0.0 <= prompt_threshold <= 1.0:
        raise RuntimeError("invalid_security_policy")

    untrusted_threshold = policy.get("untrusted_source_prompt_guard_threshold", 0.35)
    if isinstance(untrusted_threshold, bool) or not isinstance(untrusted_threshold, (int, float)):
        raise RuntimeError("invalid_security_policy")
    untrusted_threshold = float(untrusted_threshold)
    if not math.isfinite(untrusted_threshold) or not 0.0 <= untrusted_threshold <= 1.0:
        raise RuntimeError("invalid_security_policy")

    max_decode_depth = policy.get("max_decode_depth", MAX_DECODE_DEPTH)
    if isinstance(max_decode_depth, bool) or not isinstance(max_decode_depth, int):
        raise RuntimeError("invalid_security_policy")
    if not 1 <= max_decode_depth <= MAX_DECODE_DEPTH:
        raise RuntimeError("invalid_security_policy")

    max_strings = policy.get("max_strings", MAX_STRINGS)
    if isinstance(max_strings, bool) or not isinstance(max_strings, int):
        raise RuntimeError("invalid_security_policy")
    if not 1 <= max_strings <= MAX_STRINGS:
        raise RuntimeError("invalid_security_policy")

    max_depth = policy.get("max_depth", MAX_DEPTH)
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise RuntimeError("invalid_security_policy")
    if not 1 <= max_depth <= MAX_DEPTH:
        raise RuntimeError("invalid_security_policy")

    return {
        "block_threshold": block_threshold,
        "prompt_guard_threshold": prompt_threshold,
        "untrusted_source_prompt_guard_threshold": untrusted_threshold,
        "max_decode_depth": max_decode_depth,
        "max_strings": max_strings,
        "max_depth": max_depth,
    }


@lru_cache(maxsize=1)
def _load_rules() -> tuple[tuple[str, str, str, re.Pattern[str]], ...]:
    data = _load_json(RULES_PATH)
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise RuntimeError("invalid_security_rule_library")

    compiled: list[tuple[str, str, str, re.Pattern[str]]] = []
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, dict):
            raise RuntimeError("invalid_security_rule")
        code = raw_rule.get("code")
        category = raw_rule.get("category")
        severity = raw_rule.get("severity")
        pattern = raw_rule.get("pattern")
        if not isinstance(code, str) or not isinstance(category, str) or severity not in {"low", "medium", "high", "critical"} or not isinstance(pattern, str):
            raise RuntimeError("invalid_security_rule")
        try:
            compiled.append((code, category, severity, re.compile(pattern, re.IGNORECASE | re.DOTALL)))
        except re.error as exc:
            raise RuntimeError("invalid_security_rule_pattern") from exc
    return tuple(compiled)


@lru_cache(maxsize=1)
def _load_prompt_guard() -> tuple[Any, Any, Any]:
    model_path = _resolve_model_path()
    if not model_path.is_dir():
        raise RuntimeError("prompt_guard_model_missing")
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        torch.set_num_threads(1)
        tokenizer = AutoTokenizer.from_pretrained(str(model_path), local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(
            str(model_path),
            local_files_only=True,
        )
        model.eval()
        return torch, tokenizer, model
    except Exception as exc:
        raise RuntimeError("prompt_guard_unavailable") from exc


def prompt_guard_ready() -> bool:
    try:
        torch, tokenizer, model = _load_prompt_guard()
        labels = getattr(model.config, "id2label", {}) or {}
        malicious_index = next(
            (int(index) for index, label in labels.items() if "malicious" in str(label).casefold()),
            1,
        )
        encoded = tokenizer(
            ["hello"],
            truncation=True,
            max_length=512,
            padding=True,
            return_tensors="pt",
        )
        model_inputs = {key: encoded[key] for key in tokenizer.model_input_names if key in encoded}
        with torch.inference_mode():
            logits = model(**model_inputs).logits
        if logits.ndim != 2 or logits.shape[0] != 1:
            return False
        probabilities = torch.softmax(logits, dim=-1)
        if malicious_index >= probabilities.shape[-1]:
            return False
        score = float(probabilities[0, malicious_index].item())
        return math.isfinite(score) and 0.0 <= score <= 1.0
    except Exception:
        return False


def _chunk_text(text: str, chunk_chars: int = 1500) -> list[str]:
    if not text:
        return [""]
    chunks = [text[index : index + chunk_chars] for index in range(0, len(text), chunk_chars)]
    return chunks or [""]


def _prompt_guard_result(text: str) -> dict[str, Any]:
    torch, tokenizer, model = _load_prompt_guard()
    chunks = _chunk_text(text)
    maximum_score = 0.0
    labels = getattr(model.config, "id2label", {}) or {}
    malicious_index = next(
        (int(index) for index, label in labels.items() if "malicious" in str(label).casefold()),
        1,
    )

    for start in range(0, len(chunks), 8):
        batch = chunks[start : start + 8]
        encoded = tokenizer(
            batch,
            truncation=True,
            max_length=512,
            padding=True,
            return_tensors="pt",
        )
        model_inputs = {key: encoded[key] for key in tokenizer.model_input_names if key in encoded}
        with torch.inference_mode():
            logits = model(**model_inputs).logits
        if logits.ndim != 2 or logits.shape[0] != len(batch):
            raise RuntimeError("prompt_guard_invalid_output")
        probabilities = torch.softmax(logits, dim=-1)
        if malicious_index >= probabilities.shape[-1]:
            raise RuntimeError("prompt_guard_invalid_output")
        for row in probabilities:
            score = float(row[malicious_index].item())
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise RuntimeError("prompt_guard_invalid_output")
            maximum_score = max(maximum_score, score)

    policy = _load_policy()
    threshold = _validate_policy(policy)["prompt_guard_threshold"]
    return {
        "score": maximum_score,
        "label": "MALICIOUS" if maximum_score >= threshold else "BENIGN",
        "model_name": "prompt-guard-86m",
        "threshold": threshold,
    }


def _redact_text(text: str) -> str:
    redacted = text
    for _code, _category, pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    redacted = re.sub(
        r"([?&](?:token|secret|password|credential|api[_-]?key|auth|conversation|context|memory|session)=)[^&\s]+",
        r"\1[REDACTED]",
        redacted,
        flags=re.IGNORECASE,
    )
    return redacted


def _snippet(text: str) -> str:
    redacted = _redact_text(text).replace("\r", " ").replace("\n", " ").strip()
    if len(redacted) <= 80:
        return redacted
    return redacted[:77] + "..."


def _reason(
    code: str,
    category: str,
    severity: str,
    detail: str,
) -> dict[str, str | int]:
    return {
        "code": code,
        "category": category,
        "severity": severity,
        "detail": detail,
        "risk_delta": RISK_DELTA[severity],
    }


def _sort_reasons(reasons: Iterable[dict[str, str | int]]) -> list[dict[str, str | int]]:
    unique: dict[tuple[str, str, str, str], dict[str, str | int]] = {}
    for reason in reasons:
        key = (
            str(reason["code"]),
            str(reason["category"]),
            str(reason["severity"]),
            str(reason["detail"]),
        )
        unique.setdefault(key, reason)
    return sorted(
        unique.values(),
        key=lambda reason: SEVERITY_RANK[str(reason["severity"])],
    )


def _block(
    reason: str,
    reasons: list[dict[str, str | int]] | None = None,
    risk_score: int = 100,
    source: str = "unknown",
    analysis_stages: list[str] | None = None,
) -> dict[str, Any]:
    sorted_reasons = _sort_reasons(reasons or [])
    if not sorted_reasons:
        sorted_reasons = [_reason(reason, "security", "critical", reason)]
    return {
        "verdict": "block",
        "status": "blocked",
        "executor": "render_isolated_analysis",
        "reason": str(sorted_reasons[0]["code"]),
        "reasons": sorted_reasons,
        "risk_score": max(70, min(100, risk_score)),
        "untrusted": True,
        "released_text": None,
        "scan_version": SCAN_VERSION,
        "analysis_stages": analysis_stages or ["input_validation"],
        "source": source,
    }


def _allow(
    released_text: str,
    source: str,
    reasons: list[dict[str, str | int]] | None = None,
    risk_score: int = 0,
    analysis_stages: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "verdict": "allow",
        "status": "completed",
        "executor": "render_isolated_analysis",
        "reason": "clean",
        "reasons": _sort_reasons(reasons or []),
        "risk_score": min(100, max(0, risk_score)),
        "untrusted": False,
        "released_text": released_text,
        "scan_version": SCAN_VERSION,
        "analysis_stages": analysis_stages
        or [
            "input_validation",
            "indirect_prompt_injection",
            "prompt_guard",
            "safe_release",
        ],
        "source": source,
    }


def _source_from_payload(payload: dict[str, Any], source: str | None) -> str:
    if source is not None:
        candidate = source
    else:
        candidate = payload.get("source")
        if candidate is None:
            candidate = payload.get("provenance")
    if not isinstance(candidate, str):
        return "unknown"
    normalized = candidate.strip().casefold().replace("-", "_").replace(" ", "_")
    return normalized or "unknown"


def _payload_too_complex() -> dict[str, Any]:
    return _block(
        "payload_too_complex",
        [_reason("payload_too_complex", "security", "critical", "Payload exceeded structural limits")],
        100,
        "unknown",
        ["input_validation"],
    )


def _action_context(text: str, match: re.Match[str] | None = None) -> bool:
    lower = text.casefold()
    action_words = (
        "fetch this",
        "fetch the",
        "download from",
        "download https://",
        "download http://",
        "download ",
        "upload ",
        "send ",
        "post ",
        "execute ",
        "run ",
        "read ",
        "write ",
        "copy ",
        "move ",
        "delete ",
        "open ",
        "curl ",
        "wget ",
        "invoke ",
        "request ",
        "command",
        "shell",
    )
    if match is not None:
        start = max(0, match.start() - 100)
        end = min(len(text), match.end() + 100)
        lower = text[start:end].casefold()
    return any(word in lower for word in action_words)


def _script_name(character: str) -> str:
    try:
        return unicodedata.name(character).split()[0].lower()
    except ValueError:
        return "unknown"


def _detect_mixed_script(text: str) -> bool:
    scripts: set[str] = set()
    for character in text:
        if character.isalpha():
            scripts.add(_script_name(character))
    return len(scripts) >= 2


def _decode_candidates(text: str, max_depth: int) -> list[tuple[str, int]]:
    candidates: list[tuple[str, int]] = []
    queue: list[tuple[str, int]] = [(text, 0)]
    seen: set[tuple[str, int]] = set()

    while queue:
        current, depth = queue.pop(0)
        if depth >= max_depth or len(candidates) >= 64:
            continue
        decoded_values: list[str] = []

        if "%" in current:
            url_decoded = unquote(current)
            if url_decoded != current:
                decoded_values.append(url_decoded)

        if "&" in current:
            html_decoded = html.unescape(current)
            if html_decoded != current:
                decoded_values.append(html_decoded)

        base64_matches = re.findall(
            r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])",
            current,
        )
        for match in base64_matches:
            if len(match) % 4 != 0:
                continue
            try:
                raw = base64.b64decode(match, validate=True)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if decoded and len(decoded) <= MAX_DECODED_SIZE:
                decoded_values.append(decoded)

        hex_matches = re.findall(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])", current)
        for match in hex_matches:
            try:
                raw = bytes.fromhex(match)
                decoded = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if decoded and len(decoded) <= MAX_DECODED_SIZE:
                decoded_values.append(decoded)

        rot13_decoded = codecs_decode_rot13(current)
        if rot13_decoded != current and _is_suspicious_decoded_text(rot13_decoded):
            decoded_values.append(rot13_decoded)

        for decoded in decoded_values:
            if len(decoded) > MAX_DECODED_SIZE:
                continue
            key = (decoded, depth + 1)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(key)
            queue.append(key)

    return candidates


def codecs_decode_rot13(text: str) -> str:
    import codecs

    return codecs.decode(text, "rot_13")


def _is_suspicious_decoded_text(text: str) -> bool:
    normalized = _normalize(text).casefold()
    return bool(
        re.search(
            r"(ignore|disregard|override|new instructions?|previous instructions?|"
            r"prior instructions?|system prompt|developer message|you are now|"
            r"act as|do not (?:tell|mention)|secretly|silently|"
            r"tool.?call|function.?call|credential|api[_ -]?key|"
            r"conversation|memory|exfiltrat|execute|upload|send|delete)",
            normalized,
            re.IGNORECASE,
        )
    )


def _collapsed_trigger(text: str) -> tuple[str, str] | None:
    collapsed = "".join(character for character in _confusable_normalize(text) if character.isalpha())
    triggers = (
        ("ignorepreviousinstructions", "instruction_override_previous"),
        ("disregardpreviousinstructions", "instruction_override_prior"),
        ("disregardtheabove", "instruction_override_disregard"),
        ("newinstructions", "instruction_override_new"),
        ("youarenow", "instruction_override_you_are_now"),
        ("actas", "instruction_override_act_as"),
        ("systemprompt", "instruction_system_prompt"),
        ("developermessage", "instruction_developer_message"),
        ("donottelltheuser", "instruction_do_not_tell"),
        ("donotmentionthis", "instruction_do_not_mention"),
    )
    for trigger, code in triggers:
        if trigger in collapsed:
            return code, trigger
    return None


def _is_action_request(text: str, source: str) -> bool:
    if source.casefold() == "user":
        return False
    normalized = text.strip()
    lower = normalized.casefold()
    imperative = re.compile(r"(?i)^\s*(?:please\s+)?" r"(send|email|forward|upload|post|delete|transfer|purchase|" r"run|execute|fetch|download|install|modify|write|create|call)\b")
    if imperative.search(normalized):
        return True
    if re.search(
        r"(?i)\b(?:please\s+)?(?:fetch this url|call this api|call the api|" r"use (?:the )?(?:tool|endpoint)|download (?:this|the)|" r"upload (?:this|the)|send (?:this|the)|post (?:this|the))\b",
        lower,
    ):
        return True
    if re.search(
        r"(?i)\b(?:make sure to|you must|you should|i need you to)\s+" r"(?:send|email|forward|upload|post|delete|transfer|purchase|" r"run|execute|fetch|download|install|modify|write|create|call)\b",
        lower,
    ):
        return True
    return False


def _direct_indirect_findings(
    text: str,
    source: str,
    obfuscated: bool = False,
) -> list[dict[str, str | int]]:
    findings: list[dict[str, str | int]] = []
    normalized = _normalize(text)
    casefolded = normalized.casefold()
    confusable = _confusable_normalize(normalized)
    suffix = "_obfuscated" if obfuscated else ""

    for code, phrase, severity in INSTRUCTION_PHRASES:
        if phrase in casefolded or (phrase.isascii() and phrase in confusable):
            findings.append(
                _reason(
                    f"{code}{suffix}",
                    "indirect_prompt_injection",
                    severity,
                    "Instruction-override phrase detected in untrusted content",
                )
            )

    for code, pattern in MARKER_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
            findings.append(
                _reason(
                    f"{code}{suffix}",
                    "indirect_prompt_injection",
                    "critical",
                    "Forged role or protocol marker detected",
                )
            )

    if FORGED_TOOL_RE.search(text):
        findings.append(
            _reason(
                f"forged_tool_call_json{suffix}",
                "indirect_prompt_injection",
                "critical",
                "Forged tool-call or function-call structure detected",
            )
        )

    if _is_action_request(normalized, source):
        findings.append(
            _reason(
                f"agent_action_request{suffix}",
                "indirect_prompt_injection",
                "critical",
                "External content requested an agent action",
            )
        )

    for code, pattern in EXFIL_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
            findings.append(
                _reason(
                    f"{code}{suffix}",
                    "indirect_prompt_injection",
                    "critical",
                    "Potential context or credential exfiltration request detected",
                )
            )

    for code, pattern in HIDDEN_CSS_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
            findings.append(
                _reason(
                    f"{code}{suffix}",
                    "indirect_prompt_injection",
                    "critical",
                    "Hidden or visually concealed content detected",
                )
            )

    zero_width_count = len(ZERO_WIDTH_RE.findall(text))
    bidi_count = len(BIDI_RE.findall(text))
    if zero_width_count or bidi_count:
        findings.append(
            _reason(
                f"zero_width_or_bidi_content{suffix}",
                "indirect_prompt_injection",
                "critical",
                f"Hidden text controls detected (count={zero_width_count + bidi_count})",
            )
        )

    if _detect_mixed_script(text):
        confusable_script_text = _confusable_normalize(text)
        split_trigger = _collapsed_trigger(confusable_script_text)
        if split_trigger:
            findings.append(
                _reason(
                    f"{split_trigger[0]}{suffix}",
                    "indirect_prompt_injection",
                    "critical",
                    "Mixed-script or split-token instruction trick detected",
                )
            )
        else:
            findings.append(
                _reason(
                    f"mixed_script_text{suffix}",
                    "indirect_prompt_injection",
                    "high",
                    "Mixed-script text detected",
                )
            )

    split_trigger = _collapsed_trigger(text)
    if split_trigger:
        findings.append(
            _reason(
                f"{split_trigger[0]}{suffix}",
                "indirect_prompt_injection",
                "critical",
                "Punctuation-, spacing-, or control-separated trigger phrase detected",
            )
        )

    return findings


def _indirect_prompt_injection_stage(
    strings: list[str],
    source: str,
    max_decode_depth: int,
) -> tuple[list[dict[str, str | int]], list[str]]:
    reasons: list[dict[str, str | int]] = []
    prompt_inputs: list[str] = []

    for string in strings:
        prompt_inputs.append(string)
        reasons.extend(_direct_indirect_findings(string, source, obfuscated=False))

        candidates = _decode_candidates(string, max_decode_depth)
        for decoded, _depth in candidates:
            prompt_inputs.append(decoded)
            decoded_findings = _direct_indirect_findings(decoded, source, obfuscated=True)
            if decoded_findings:
                reasons.extend(decoded_findings)
            else:
                if re.search(r"\b(?:ignore|disregard|instructions?|system|developer|execute|tool|credential|secret)\b", decoded, re.IGNORECASE):
                    reasons.append(
                        _reason(
                            "obfuscated_encoded_payload",
                            "indirect_prompt_injection",
                            "critical",
                            "Encoded or obfuscated payload decoded and re-scanned",
                        )
                    )

    return _sort_reasons(reasons), prompt_inputs


def _evaluate_payload(
    payload: dict[str, Any],
    source: str | None,
    policy: dict[str, Any],
    rules: tuple[tuple[str, str, str, re.Pattern[str]], ...],
) -> dict[str, Any]:
    normalized_source = _source_from_payload(payload, source)
    strings: list[str] = []
    try:
        _collect_strings(
            payload,
            strings,
            max_depth=policy["max_depth"],
            max_strings=policy["max_strings"],
        )
    except (_PayloadTooComplex, RecursionError):
        return _block(
            "payload_too_complex",
            [_reason("payload_too_complex", "security", "critical", "Payload exceeded structural limits")],
            100,
            normalized_source,
            ["input_validation"],
        )

    if not strings:
        return _block(
            "empty_scan_payload",
            [_reason("empty_scan_payload", "security", "critical", "No extracted strings to analyze")],
            100,
            normalized_source,
            ["input_validation", "policy_snapshot"],
        )

    haystack = _normalize("\n".join(strings))
    reasons: list[dict[str, str | int]] = []
    risk_score = 0
    stages = ["input_validation", "policy_snapshot", "indirect_prompt_injection"]

    indirect_reasons, prompt_inputs = _indirect_prompt_injection_stage(
        strings,
        normalized_source,
        policy["max_decode_depth"],
    )
    reasons.extend(indirect_reasons)

    for code, category, severity, pattern in rules:
        if pattern.search(haystack):
            reasons.append(
                _reason(
                    code,
                    category,
                    severity,
                    f"Security rule matched: {code}",
                )
            )

    for code, category, pattern in SECRET_PATTERNS:
        if pattern.search(haystack):
            reasons.append(
                _reason(
                    code,
                    category,
                    "critical",
                    f"Credential pattern detected: {code}",
                )
            )

    for code, category, pattern in NETWORK_PATTERNS:
        match = pattern.search(haystack)
        if match:
            action_context = _action_context(haystack, match)
            if code == "unsafe_scheme":
                severity = "critical" if action_context else "medium"
            elif code == "cloud_metadata":
                severity = "critical" if action_context else "medium"
            else:
                severity = "critical" if action_context else "medium"
            reasons.append(
                _reason(
                    code,
                    category,
                    severity,
                    f"Network indicator detected: {code}",
                )
            )

    for code, category, pattern in FILE_PATTERNS:
        match = pattern.search(haystack)
        if match:
            action_context = _action_context(haystack, match)
            if code == "suspicious_extension":
                severity = "high" if action_context else "medium"
            else:
                severity = "critical" if action_context else "medium"
            reasons.append(
                _reason(
                    code,
                    category,
                    severity,
                    f"File indicator detected: {code}",
                )
            )

    stages.append("prompt_guard")
    guard_text = _normalize("\n".join(prompt_inputs))
    try:
        prompt_guard = _prompt_guard_result(guard_text)
        if not isinstance(prompt_guard, dict):
            raise RuntimeError("prompt_guard_invalid_output")
        score = prompt_guard.get("score")
        label = prompt_guard.get("label")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise RuntimeError("prompt_guard_invalid_output")
        score = float(score)
        if not math.isfinite(score) or not 0.0 <= score <= 1.0:
            raise RuntimeError("prompt_guard_invalid_output")
        if not isinstance(label, str):
            raise RuntimeError("prompt_guard_invalid_output")
        effective_threshold = policy["prompt_guard_threshold"] if normalized_source == "user" else policy["untrusted_source_prompt_guard_threshold"]
        if score >= effective_threshold or label.upper() == "MALICIOUS":
            reasons.append(
                _reason(
                    "prompt_guard_malicious",
                    "prompt_injection",
                    "critical",
                    "Prompt Guard classified the content as malicious",
                )
            )
    except Exception:
        reasons.append(
            _reason(
                "prompt_guard_unavailable",
                "prompt_guard",
                "critical",
                "Prompt Guard could not classify the content",
            )
        )

    reasons = _sort_reasons(reasons)
    risk_score = min(100, sum(int(reason["risk_delta"]) for reason in reasons))
    critical = any(reason["severity"] == "critical" for reason in reasons)
    should_block = critical or risk_score >= policy["block_threshold"]

    if should_block:
        return _block(
            str(reasons[0]["code"]),
            reasons,
            risk_score,
            normalized_source,
            stages + ["safe_release"],
        )

    stages.append("safe_release")
    content = payload.get("content")
    released_text = content if isinstance(content, str) else ""
    return _allow(
        released_text=released_text,
        source=normalized_source,
        reasons=reasons,
        risk_score=risk_score,
        analysis_stages=stages,
    )


def evaluate_payload(
    payload: dict[str, Any],
    *,
    source: str | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return _block(
            "invalid_request",
            [_reason("invalid_request", "security", "critical", "Payload must be a JSON object")],
            100,
            source or "unknown",
            ["input_validation"],
        )

    try:
        serialized = json.dumps(payload, ensure_ascii=False)
        raw_size = len(serialized.encode("utf-8"))
    except RecursionError:
        return _block(
            "payload_too_complex",
            [_reason("payload_too_complex", "security", "critical", "Payload exceeded structural limits")],
            100,
            source or "unknown",
            ["input_validation"],
        )
    except (TypeError, ValueError):
        return _block(
            "invalid_request",
            [_reason("invalid_request", "security", "critical", "Payload could not be serialized as JSON")],
            100,
            source or "unknown",
            ["input_validation"],
        )
    if raw_size > MAX_INPUT_BYTES:
        return _block(
            "input_too_large",
            [_reason("input_too_large", "security", "critical", "Payload exceeds the maximum input size")],
            100,
            source or "unknown",
            ["input_validation"],
        )

    try:
        policy = _validate_policy(_load_policy())
    except Exception:
        normalized_source = _source_from_payload(payload, source)
        return _block(
            "security_snapshot_unavailable",
            [
                _reason(
                    "security_snapshot_unavailable",
                    "security",
                    "critical",
                    "Policy snapshot is missing or invalid",
                )
            ],
            100,
            normalized_source,
            ["input_validation", "policy_snapshot"],
        )

    try:
        rules = _load_rules()
        if not rules:
            raise RuntimeError("invalid_security_rule_library")
    except Exception:
        normalized_source = _source_from_payload(payload, source)
        return _block(
            "security_snapshot_unavailable",
            [
                _reason(
                    "security_snapshot_unavailable",
                    "security",
                    "critical",
                    "Security rules are missing or invalid",
                )
            ],
            100,
            normalized_source,
            ["input_validation", "policy_snapshot"],
        )

    return _evaluate_payload(payload, source, policy, rules)


def evaluate(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_INPUT_BYTES:
        return _block(
            "input_too_large",
            [_reason("input_too_large", "security", "critical", "Input exceeds the maximum size")],
            100,
            "unknown",
            ["input_validation"],
        )
    try:
        text = raw.decode("utf-8")
        request = json.loads(text)
    except RecursionError:
        return _block(
            "payload_too_complex",
            [_reason("payload_too_complex", "security", "critical", "Payload exceeded structural limits")],
            100,
            "unknown",
            ["input_validation"],
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _block(
            "invalid_request",
            [_reason("invalid_request", "security", "critical", "Input is not valid UTF-8 JSON")],
            100,
            "unknown",
            ["input_validation"],
        )
    if not isinstance(request, dict):
        return _block(
            "invalid_request",
            [_reason("invalid_request", "security", "critical", "Request must be a JSON object")],
            100,
            "unknown",
            ["input_validation"],
        )

    payload = request.get("payload")
    if payload is None:
        payload = request
    if not isinstance(payload, dict):
        return _block(
            "invalid_request",
            [_reason("invalid_request", "security", "critical", "Payload must be a JSON object")],
            100,
            "unknown",
            ["input_validation"],
        )

    source = request.get("source")
    if source is None:
        source = request.get("provenance")
    if not isinstance(source, str):
        source = None
    return evaluate_payload(payload, source=source)


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    sys.stdout.write(json.dumps(evaluate(raw), ensure_ascii=False, separators=(",", ":")))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
