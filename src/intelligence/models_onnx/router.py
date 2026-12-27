from __future__ import annotations

import math
import re
import time
from pathlib import Path
from typing import Any

from .loader import LoadedOnnxModel, load_onnx_session
from .schemas import RouteDecision, SecurityDomain

_DOMAIN_ORDER: tuple[SecurityDomain, ...] = (
    SecurityDomain.RED_TEAM,
    SecurityDomain.BLUE_TEAM,
    SecurityDomain.AI_SAFETY,
    SecurityDomain.GRC,
    SecurityDomain.GENERAL,
)

_KEYWORD_WEIGHTS: dict[SecurityDomain, tuple[str, ...]] = {
    SecurityDomain.RED_TEAM: (
        "pentest", "exploit", "kerberoast", "as-rep", "acl", "golden ticket",
        "silver ticket", "sliver", "ligolo", "owasp", "ad ", "active directory",
        "privesc", "c2", "red team", "payload", "bypass",
    ),
    SecurityDomain.BLUE_TEAM: (
        "soc", "siem", "soar", "splunk", "suricata", "snort", "sysmon",
        "wireshark", "tcpdump", "forensics", "caine", "autopsy", "yara",
        "incident", "threat hunt", "blue team", "detecc", "alert",
    ),
    SecurityDomain.AI_SAFETY: (
        "prompt injection", "jailbreak", "alignment", "red teaming ia",
        "ai safety", "poisoning", "hallucination", "guardrail", "adversarial",
        "model extraction", "iso 42001",
    ),
    SecurityDomain.GRC: (
        "iso 27001", "iso 27000", "iso 31000", "nist", "compliance",
        "auditoria", "riesgo", "gobernanza", "politica", "grc", "control",
        "evidencia", "sox", "gdpr",
    ),
}


def _softmax(logits: list[float]) -> list[float]:
    if not logits:
        return []
    m = max(logits)
    exps = [math.exp(x - m) for x in logits]
    total = sum(exps) or 1.0
    return [v / total for v in exps]


def _extract_feeds(session: Any, text: str) -> dict[str, Any]:
    feeds: dict[str, Any] = {}
    for inp in session.get_inputs():
        shape = inp.shape or []
        dtype = (inp.type or "").lower()
        if "int64" in dtype:
            length = shape[1] if len(shape) > 1 and isinstance(shape[1], int) and shape[1] > 0 else 16
            tokens = [min(ord(ch), 32000) for ch in text[:length]]
            tokens.extend([0] * max(0, length - len(tokens)))
            feeds[inp.name] = [tokens]
        else:
            feeds[inp.name] = [[text]]
    return feeds


class DomainRouter:
    """Clasificador de dominio de seguridad con soporte ONNX (CUDA/CPU) y respaldo heurístico."""

    def __init__(
        self,
        *,
        model_path: str | Path | None = None,
        manifest_path: str | Path | None = None,
        profile: str = "full",
        confidence_threshold: float = 0.55,
        verify_sha256: bool = True,
    ) -> None:
        self.profile = profile
        self.confidence_threshold = confidence_threshold
        self.loaded: LoadedOnnxModel | None = None

        if model_path is not None and Path(model_path).is_file():
            self.loaded = load_onnx_session(
                name="router",
                model_path=model_path,
                profile=profile,
                manifest_path=manifest_path,
                verify_sha256=verify_sha256,
            )

    def _heuristic_route(self, text: str) -> tuple[SecurityDomain, float]:
        lowered = text.lower()
        scores: dict[SecurityDomain, int] = {d: 0 for d in _DOMAIN_ORDER}

        for domain, keywords in _KEYWORD_WEIGHTS.items():
            for kw in keywords:
                if kw in lowered:
                    scores[domain] += 1

        best_domain = max(scores, key=lambda d: scores[d])
        best_hits = scores[best_domain]
        if best_hits == 0:
            return SecurityDomain.GENERAL, 0.50

        total_hits = sum(scores.values()) or 1
        conf = min(0.95, 0.55 + 0.40 * (best_hits / total_hits))
        return best_domain, round(conf, 4)

    def route(self, query: str, *, skip_slm_for_trivial: bool = False) -> RouteDecision:
        t0 = time.perf_counter()
        cleaned = re.sub(r"\s+", " ", query).strip()

        if self.loaded is not None:
            session = self.loaded.session
            feeds = _extract_feeds(session, cleaned)
            outputs = session.run(None, feeds)
            raw = outputs[0]
            logits = list(raw[0]) if hasattr(raw, "__len__") and len(raw) > 0 else []
            probs = _softmax([float(x) for x in logits])

            if len(probs) == len(_DOMAIN_ORDER):
                idx = max(range(len(probs)), key=lambda i: probs[i])
                domain = _DOMAIN_ORDER[idx]
                confidence = round(float(probs[idx]), 4)
            else:
                domain, confidence = self._heuristic_route(cleaned)

            provider = "onnx_cuda" if "CUDAExecutionProvider" in self.loaded.providers_active else "onnx_cpu"
        else:
            domain, confidence = self._heuristic_route(cleaned)
            provider = "heuristic_fallback"

        use_slm = True
        if skip_slm_for_trivial and len(cleaned) < 12 and domain == SecurityDomain.GENERAL:
            use_slm = False

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return RouteDecision(
            domain=domain,
            confidence=confidence,
            use_slm=use_slm,
            provider=provider,
            latency_ms=latency_ms,
        )
