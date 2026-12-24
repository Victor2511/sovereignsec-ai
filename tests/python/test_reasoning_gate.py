from __future__ import annotations

import pytest

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from src.core_ai.reasoning import execute_reasoning


class FakeRunner:
    def __init__(
        self,
        onnx_result: FunctionResult,
        slm_result: FunctionResult | None = None,
        fallback_result: FunctionResult | None = None,
    ) -> None:
        self.onnx_result = onnx_result
        self.slm_result = slm_result or onnx_result
        self.fallback_result = fallback_result
        self.fallback_calls: list[str] = []

    def run_onnx(self, task: str, context: dict) -> FunctionResult:
        return self.onnx_result.model_copy(deep=True)

    def run_slm_or_local(
        self, task: str, context: dict, level: ReasoningLevel
    ) -> FunctionResult:
        res = self.slm_result.model_copy(deep=True)
        res.level_used = level
        return res

    def run_fallback_model(
        self, task: str, context: dict, model_name: str
    ) -> FunctionResult:
        self.fallback_calls.append(model_name)
        assert self.fallback_result is not None
        return self.fallback_result.model_copy(deep=True)


def test_abstains_when_observed_facts_empty() -> None:
    runner = FakeRunner(
        onnx_result=FunctionResult(
            function_name="detectar_anomalia",
            observed_facts=[],
            hypotheses=["Posible escaneo"],
            abstained=False,
        )
    )

    res = execute_reasoning(
        task="detectar_anomalia",
        context={"source": "sysmon"},
        runner=runner,
        profile="full",
        requested_level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
    )

    assert res.abstained is True
    assert res.abstention_reason == "missing_observed_facts"
    assert runner.fallback_calls == []


def test_validator_rejects_and_forces_abstention() -> None:
    runner = FakeRunner(
        onnx_result=FunctionResult(
            function_name="analizar_evidencia",
            observed_facts=["Puerto 445 abierto"],
            abstained=False,
        )
    )

    def reject_all(_: FunctionResult) -> tuple[bool, str | None]:
        return False, "schema_mismatch"

    res = execute_reasoning(
        task="analizar_evidencia",
        context={},
        runner=runner,
        requested_level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        validator=reject_all,
    )

    assert res.abstained is True
    assert res.abstention_reason == "schema_mismatch"


def test_gemma26b_not_called_in_lite_profile() -> None:
    abstained = FunctionResult(
        function_name="generar_informe",
        observed_facts=[],
        abstained=True,
        abstention_reason="low_confidence",
    )
    runner = FakeRunner(
        onnx_result=abstained,
        slm_result=abstained,
        fallback_result=FunctionResult(
            function_name="generar_informe",
            observed_facts=["Hallazgo verificado"],
            abstained=False,
        ),
    )

    res = execute_reasoning(
        task="generar_informe",
        context={},
        runner=runner,
        profile="lite",
        requested_level=ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
        allow_gemma26b_fallback=True,
    )

    assert res.abstained is True
    assert runner.fallback_calls == []


def test_gemma26b_called_only_in_full_level2_when_allowed() -> None:
    abstained = FunctionResult(
        function_name="generar_informe",
        observed_facts=[],
        abstained=True,
        abstention_reason="slm_abstained",
    )
    fallback_ok = FunctionResult(
        function_name="generar_informe",
        profile="full",
        level_used=ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
        observed_facts=["Correlación Sysmon + Nmap confirmada"],
        abstained=False,
    )
    runner = FakeRunner(
        onnx_result=abstained,
        slm_result=abstained,
        fallback_result=fallback_ok,
    )

    res = execute_reasoning(
        task="generar_informe",
        context={},
        runner=runner,
        profile="full",
        requested_level=ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
        allow_gemma26b_fallback=True,
    )

    assert res.abstained is False
    assert runner.fallback_calls == ["gemma26b-dsh:latest"]
