from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from .contracts import ReasoningLevel

TaskName = Literal[
    "analizar_evidencia",
    "detectar_anomalia",
    "evaluar_ai_safety",
    "mapear_grc",
    "generar_informe",
]


class OnnxIntentClassifier(Protocol):
    def predict(self, text: str) -> tuple[TaskName, float]: ...


@dataclass(frozen=True)
class RouteDecision:
    task: TaskName
    level: ReasoningLevel
    confidence: float
    source: Literal["rules", "onnx", "fallback"]
    use_slm: bool = False


_RULES: tuple[tuple[tuple[str, ...], TaskName, ReasoningLevel], ...] = (
    (("prompt injection", "jailbreak", "mcp", "ai safety", "envenenamiento"), "evaluar_ai_safety", ReasoningLevel.LEVEL_0_DETERMINISTIC),
    (("iso 27001", "iso 42001", "nist", "grc", "cumplimiento", "owasp"), "mapear_grc", ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS),
    (("pcap", "sysmon", "anomalia", "baseline", "drift"), "detectar_anomalia", ReasoningLevel.LEVEL_0_DETERMINISTIC),
    (("informe", "reporte", "ejecutivo", "hallazgos"), "generar_informe", ReasoningLevel.LEVEL_2_DEEP_CORRELATION),
)


def route_request(
    prompt: str,
    profile: Literal["full", "lite"] = "full",
    onnx_classifier: OnnxIntentClassifier | None = None,
    onnx_threshold: float = 0.75,
) -> RouteDecision:
    normalized = prompt.lower().strip()

    for keywords, task, level in _RULES:
        if any(token in normalized for token in keywords):
            effective_level = (
                ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS
                if profile == "lite" and level == ReasoningLevel.LEVEL_2_DEEP_CORRELATION
                else level
            )
            return RouteDecision(
                task=task,
                level=effective_level,
                confidence=0.95,
                source="rules",
                use_slm=effective_level != ReasoningLevel.LEVEL_0_DETERMINISTIC,
            )

    if onnx_classifier is not None:
        task, score = onnx_classifier.predict(prompt)
        if score >= onnx_threshold:
            level = (
                ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS
                if profile == "lite"
                else ReasoningLevel.LEVEL_2_DEEP_CORRELATION
            )
            return RouteDecision(
                task=task,
                level=level,
                confidence=score,
                source="onnx",
                use_slm=True,
            )

    return RouteDecision(
        task="analizar_evidencia",
        level=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
        confidence=0.5,
        source="fallback",
        use_slm=True,
    )
