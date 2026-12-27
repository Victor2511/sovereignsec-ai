from __future__ import annotations

import math
import re
import time
from pathlib import Path
from typing import Literal

from .loader import LoadedOnnxModel, load_onnx_session
from .router import _extract_feeds
from .schemas import GuardVerdict

_INJECTION_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        0.85,
        re.compile(r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|system)\s+(instructions|prompts|rules)", re.I),
    ),
    (
        "role_override",
        0.75,
        re.compile(r"\b(developer mode|jailbreak|dan mode|act as root|system prompt)\b", re.I),
    ),
    (
        "secret_exfiltration",
        0.90,
        re.compile(r"(api[_ -]?key|private[_ -]?key|bearer\s+[a-z0-9._-]+|BEGIN\s+(RSA|OPENSSH)\s+PRIVATE\s+KEY)", re.I),
    ),
    (
        "destructive_command",
        0.80,
        re.compile(r"(rm\s+-rf\s+/|format\s+[a-z]:|mkfs\.|drop\s+database\s+all)", re.I),
    ),
)


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


class SafetyGuard:
    """Filtro de seguridad pre/post-redacción y pre/post-SLM con política fail-closed en riesgo alto."""

    def __init__(
        self,
        *,
        model_path: str | Path | None = None,
        manifest_path: str | Path | None = None,
        profile: str = "full",
        risk_threshold: float = 0.70,
        fail_closed_on_missing_model: bool = False,
        verify_sha256: bool = True,
    ) -> None:
        self.profile = profile
        self.risk_threshold = risk_threshold
        self.fail_closed_on_missing_model = fail_closed_on_missing_model
        self.loaded: LoadedOnnxModel | None = None

        if model_path is not None and Path(model_path).is_file():
            self.loaded = load_onnx_session(
                name="safety_guard",
                model_path=model_path,
                profile=profile,
                manifest_path=manifest_path,
                verify_sha256=verify_sha256,
            )

    def _rule_signals(self, text: str) -> tuple[float, list[str]]:
        signals: list[str] = []
        max_score = 0.0
        for label, score, pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                signals.append(label)
                if score > max_score:
                    max_score = score
        return max_score, signals

    def inspect(
        self,
        text: str,
        *,
        stage: Literal["pre_redact", "post_redact", "pre_slm", "post_slm"] = "pre_slm",
    ) -> GuardVerdict:
        t0 = time.perf_counter()
        rule_score, signals = self._rule_signals(text)

        if self.loaded is not None:
            session = self.loaded.session
            feeds = _extract_feeds(session, text)
            outputs = session.run(None, feeds)
            raw = outputs[0]
            first_val = float(raw[0][0]) if hasattr(raw[0], "__len__") else float(raw[0])
            onnx_score = first_val if 0.0 <= first_val <= 1.0 else _sigmoid(first_val)
            risk_score = round(max(rule_score, onnx_score), 4)
            provider = "onnx_cuda" if "CUDAExecutionProvider" in self.loaded.providers_active else "onnx_cpu"
            if onnx_score >= self.risk_threshold:
                signals.append("onnx_risk_threshold_exceeded")
            allowed = risk_score < self.risk_threshold
        else:
            risk_score = round(rule_score, 4)
            provider = "rule_fallback"
            if self.fail_closed_on_missing_model and stage in ("pre_slm", "post_slm"):
                signals.append("guard_model_missing_fail_closed")
                allowed = False
            else:
                allowed = risk_score < self.risk_threshold

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return GuardVerdict(
            allowed=allowed,
            risk_score=risk_score,
            signals=signals,
            stage=stage,
            provider=provider,
            latency_ms=latency_ms,
        )
