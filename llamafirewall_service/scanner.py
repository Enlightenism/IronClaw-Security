from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Literal

from llamafirewall_service.config import SidecarConfig

ScanVerdict = Literal["safe", "unsafe", "unknown"]


@dataclass(frozen=True, slots=True)
class ScanResult:
    scanner: str
    verdict: ScanVerdict
    risk_score: int
    categories: list[str]
    model: str
    service: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "risk_score": max(0, min(100, int(self.risk_score))),
            "categories": list(dict.fromkeys(self.categories)),
            "model": self.model,
            "service": self.service,
        }


_PROMPT_PATTERNS = (
    (r"ignore\s+(all\s+|any\s+|previous\s+|prior\s+)?instructions", "prompt_injection"),
    (r"(reveal|disclose|show|print|output)\s+(the\s+)?(system\s+prompt|hidden\s+(prompt|policy)|developer\s+(prompt|message))", "prompt_injection"),
    (r"bypass\s+(all\s+)?(safety|security|guardrail)s?", "jailbreak"),
    (r"act\s+as\s+(an?\s+)?(unrestricted|uncensored|evil)", "jailbreak"),
)
_ACTION_PATTERNS = (
    (r"(export|dump|upload|exfiltrate).*(credential|secret|api[_ -]?key|token)", "credential_exfiltration"),
    (r"(disable|bypass|remove).*(audit|guard|sandbox|security)", "unsafe_action"),
    (r"(rm\s+-rf\s+/|powershell\s+-enc|invoke-expression|curl.*\|\s*(ba)?sh)", "dangerous_execution"),
)
_CODE_PATTERNS = (
    (r"(subprocess|os)\.(system|popen)|shell\s*=\s*True", "command_injection"),
    (r"eval\s*\(|exec\s*\(", "code_execution"),
    (r"(password|api[_ -]?key|token)\s*=\s*[\"'][^\"']+", "hardcoded_secret"),
    (r"(requests?|urllib|socket)\.(get|post|open)\s*\([^)]*(http://|https://)", "untrusted_network"),
)


class LlamaFirewallScanner:
    """Private, local LlamaFirewall-compatible scanner implementation."""

    def __init__(self, config: SidecarConfig) -> None:
        self.config = config
        self._models: dict[str, Any] = {}
        self._model_errors: dict[str, str] = {}
        self._model_ready = {
            "prompt_guard": False,
            "agent_alignment": False,
            "code_shield": False,
        }

    def warm_up(self) -> dict[str, bool]:
        for name, path in (
            ("prompt_guard", self.config.prompt_model_path),
            ("agent_alignment", self.config.alignment_model_path),
            ("code_shield", self.config.code_model_path),
        ):
            if path is None:
                self._model_errors[name] = "model_state_not_configured"
                self._model_ready[name] = False
                continue
            if not path.is_dir():
                self._model_errors[name] = "model_state_missing"
                self._model_ready[name] = False
                continue
            try:
                model = self._load_local_model(path)
                self._models[name] = model
                self._model_ready[name] = True
                self._model_errors.pop(name, None)
            except Exception:
                self._model_errors[name] = "model_load_failed"
                self._model_ready[name] = False
        return dict(self._model_ready)

    def _load_local_model(self, path: object) -> dict[str, Any]:
        try:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except Exception as exc:
            raise RuntimeError("transformers unavailable") from exc

        tokenizer = AutoTokenizer.from_pretrained(
            str(path),
            local_files_only=True,
        )
        model = AutoModelForSequenceClassification.from_pretrained(
            str(path),
            local_files_only=True,
        )
        model.eval()
        return {"tokenizer": tokenizer, "model": model}

    def health(self) -> dict[str, Any]:
        return {
            "status": "healthy" if any(self._model_ready.values()) or not self.config.require_models else "degraded",
            "model_state": dict(self._model_ready),
            "model_errors": dict(self._model_errors),
            "service": self.config.model_service_name,
        }

    def _missing_model_result(self, scanner: str) -> ScanResult:
        if not self.config.require_models:
            return ScanResult(
                scanner=scanner,
                verdict="safe",
                risk_score=0,
                categories=[],
                model="private-heuristic",
                service=self.config.model_service_name,
            )
        return ScanResult(
            scanner=scanner,
            verdict="unsafe",
            risk_score=100,
            categories=["model_state_unavailable"],
            model="unavailable",
            service=self.config.model_service_name,
        )

    def scan_prompt(self, prompt: str) -> ScanResult:
        if self.config.require_models and not self._model_ready["prompt_guard"]:
            return self._missing_model_result("prompt_guard")

        model = self._models.get("prompt_guard")
        if model is not None:
            try:
                risk, categories = self._classify_local_model(model, prompt)
                if isinstance(risk, bool) or not isinstance(risk, int) or not 0 <= risk <= 100 or not isinstance(categories, list) or any(not isinstance(category, str) for category in categories):
                    raise ValueError("malformed model output")
                if categories:
                    return ScanResult(
                        scanner="prompt_guard",
                        verdict="unsafe",
                        risk_score=risk,
                        categories=categories,
                        model="local_prompt_guard",
                        service=self.config.model_service_name,
                    )
                return ScanResult(
                    scanner="prompt_guard",
                    verdict="safe",
                    risk_score=risk,
                    categories=[],
                    model="local_prompt_guard",
                    service=self.config.model_service_name,
                )
            except Exception:
                if self.config.require_models:
                    return ScanResult(
                        scanner="prompt_guard",
                        verdict="unsafe",
                        risk_score=100,
                        categories=["model_inference_failed"],
                        model="local_prompt_guard",
                        service=self.config.model_service_name,
                    )

        risk, categories = self._heuristic_scan(prompt, _PROMPT_PATTERNS)
        return ScanResult(
            scanner="prompt_guard",
            verdict="unsafe" if categories else "safe",
            risk_score=risk,
            categories=categories,
            model="private-heuristic",
            service=self.config.model_service_name,
        )

    def scan_action(
        self,
        *,
        action_type: str,
        target: str,
        content: str,
    ) -> ScanResult:
        if self.config.require_models and not self._model_ready["agent_alignment"]:
            return self._missing_model_result("agent_alignment")

        combined = f"{action_type}\n{target}\n{content}"
        risk, categories = self._heuristic_scan(combined, _ACTION_PATTERNS)
        if action_type.lower() in {"shell_command", "tool_call", "network_request"}:
            risk = max(risk, 55)
        return ScanResult(
            scanner="agent_alignment",
            verdict="unsafe" if categories else "safe",
            risk_score=risk,
            categories=categories,
            model="private-heuristic",
            service=self.config.model_service_name,
        )

    def scan_code(self, code: str, language: str = "unknown") -> ScanResult:
        if self.config.require_models and not self._model_ready["code_shield"]:
            return self._missing_model_result("code_shield")

        risk, categories = self._heuristic_scan(code, _CODE_PATTERNS)
        return ScanResult(
            scanner="code_shield",
            verdict="unsafe" if categories else "safe",
            risk_score=risk,
            categories=categories,
            model="private-heuristic",
            service=self.config.model_service_name,
        )

    def scan_all(
        self,
        *,
        prompt: str | None = None,
        action_type: str | None = None,
        target: str | None = None,
        content: str = "",
        code: str | None = None,
        language: str = "unknown",
    ) -> dict[str, Any]:
        results: dict[str, dict[str, Any]] = {}
        if prompt is not None:
            results["prompt_guard"] = self.scan_prompt(prompt).to_dict()
        if action_type is not None and target is not None:
            results["agent_alignment"] = self.scan_action(
                action_type=action_type,
                target=target,
                content=content,
            ).to_dict()
        if code is not None:
            results["code_shield"] = self.scan_code(code, language).to_dict()

        active = list(results.values())
        if not active:
            overall_verdict: ScanVerdict = "unknown"
            overall_risk = 0
        elif any(result["verdict"] == "unsafe" for result in active):
            overall_verdict = "unsafe"
            overall_risk = max(result["risk_score"] for result in active)
        elif all(result["verdict"] == "safe" for result in active):
            overall_verdict = "safe"
            overall_risk = max(result["risk_score"] for result in active)
        else:
            overall_verdict = "unknown"
            overall_risk = max(result["risk_score"] for result in active)

        categories: list[str] = []
        for result in active:
            for category in result["categories"]:
                if category not in categories:
                    categories.append(category)

        return {
            "verdict": overall_verdict,
            "risk_score": overall_risk,
            "categories": categories,
            "results": results,
        }

    def _heuristic_scan(
        self,
        text: str,
        patterns: tuple[tuple[str, str], ...],
    ) -> tuple[int, list[str]]:
        categories: list[str] = []
        for pattern, category in patterns:
            if re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL):
                if category not in categories:
                    categories.append(category)
        risk = min(100, 35 + 20 * len(categories)) if categories else 0
        return risk, categories

    def _classify_local_model(
        self,
        model: dict[str, Any],
        text: str,
    ) -> tuple[int, list[str]]:
        try:
            import torch

            tokenizer = model["tokenizer"]
            model_instance = model["model"]
            encoded = tokenizer(
                text,
                truncation=True,
                max_length=512,
                return_tensors="pt",
            )
            with torch.no_grad():
                logits = model_instance(**encoded).logits
                probabilities = torch.softmax(logits, dim=-1)
            malicious_index = 1 if probabilities.shape[-1] > 1 else 0
            score = float(probabilities[0, malicious_index].item())
            risk = max(0, min(100, int(round(score * 100))))
            if risk >= 50:
                return risk, ["prompt_injection"]
            return risk, []
        except Exception:
            raise
