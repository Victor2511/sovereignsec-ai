from __future__ import annotations

from typing import Callable, Protocol
from .contracts import FunctionResult, ReasoningLevel


class BackendRunner(Protocol):
    def run_onnx(self, task: str, context: dict) -> FunctionResult: ...
    def run_slm_or_local(self, task: str, context: dict, level: ReasoningLevel) -> FunctionResult: ...
    def run_fallback_model(self, task: str, context: dict, model_name: str) -> FunctionResult: ...


def execute_reasoning(
    task: str,
    context: dict,
    runner: BackendRunner,
    profile: str = "full",
    requested_level: ReasoningLevel = ReasoningLevel.LEVEL_0_DETERMINISTIC,
    allow_gemma26b_fallback: bool = False,
    validator: Callable[[FunctionResult], tuple[bool, str | None]] | None = None,
) -> FunctionResult:
    # Nivel 0: determinista / ONNX / reglas
    result = runner.run_onnx(task, context)
    if requested_level == ReasoningLevel.LEVEL_0_DETERMINISTIC and not result.abstained:
        return _apply_gate(result, validator)

    # Nivel 1 o 2: síntesis acotada o correlación profunda
    if requested_level in (ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS, ReasoningLevel.LEVEL_2_DEEP_CORRELATION):
        candidate = runner.run_slm_or_local(task, context, requested_level)

        # Respaldo gemma26b solo en Nivel 2 + perfil full + explícitamente habilitado
        if (
            candidate.abstained
            and requested_level == ReasoningLevel.LEVEL_2_DEEP_CORRELATION
            and profile == "full"
            and allow_gemma26b_fallback
        ):
            candidate = runner.run_fallback_model(task, context, "gemma26b-dsh:latest")

        result = candidate

    return _apply_gate(result, validator)


def _apply_gate(
    result: FunctionResult,
    validator: Callable[[FunctionResult], tuple[bool, str | None]] | None,
) -> FunctionResult:
    if not result.observed_facts and not result.abstained:
        result.abstained = True
        result.abstention_reason = "missing_observed_facts"
        return result

    if validator is not None:
        ok, reason = validator(result)
        if not ok:
            result.abstained = True
            result.abstention_reason = reason or "validator_rejected"

    return result
