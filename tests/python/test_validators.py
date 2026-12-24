from __future__ import annotations

import math
from typing import Any

import pytest
from pydantic import ValidationError

from src.core_ai.contracts import EvidenceRef, FunctionResult, ReasoningLevel
from src.core_ai.functions import (
    FunctionAdapters,
    analizar_evidencia,
    detectar_anomalia,
    generar_informe,
)
from src.core_ai.validators import (
    ValidationPolicy,
    build_default_validator,
    compose_validators,
    validate_abstention_contract,
    validate_confidence_bounds,
    validate_epistemic_separation,
    validate_evidence_grounding,
    validate_runtime_integrity,
)


class _FixedRunner:
    def __init__(self, result: FunctionResult) -> None:
        self._result = result
        self.audit_db = None

    def run_onnx(
        self,
        task: str,
        context: dict[str, Any],
        *,
        manifest: Any = None,
        profile: str = "full",
        level: int | ReasoningLevel = 0,
    ) -> FunctionResult:
        return self._result.model_copy(deep=True)


def _valid_sha256() -> str:
    return "a" * 64


def test_abstention_and_confidence_validators() -> None:
    # Abstención sin motivo debe fallar
    abstained_no_reason = FunctionResult(
        function_name="analizar_evidencia",
        profile="lite",
        level_used=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
        abstained=True,
        abstention_reason="",
    )
    ok, reason = validate_abstention_contract(abstained_no_reason)
    assert ok is False
    assert reason == "missing_abstention_reason"

    # Abstención con motivo válido pasa
    abstained_ok = abstained_no_reason.model_copy(update={"abstention_reason": "no_evidence"})
    assert validate_abstention_contract(abstained_ok) == (True, None)

    # No abstenido sin observed_facts falla
    no_facts = FunctionResult(
        function_name="detectar_anomalia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        observed_facts=[],
        abstained=False,
    )
    assert validate_abstention_contract(no_facts) == (False, "missing_observed_facts")

    # Contrato Pydantic: NaN es rechazado al construir
    with pytest.raises(ValidationError):
        FunctionResult(
            function_name="detectar_anomalia",
            profile="full",
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=["cpu_spike"],
            confidence=math.nan,
        )

    # Validador en aislamiento: NaN y fuera de rango vía model_construct
    nan_conf = FunctionResult.model_construct(
        function_name="detectar_anomalia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        observed_facts=["cpu_spike"],
        hypotheses=[],
        counter_evidence=[],
        evidence_refs=[],
        confidence=math.nan,
        abstained=False,
        abstention_reason=None,
        payload={},
    )
    assert validate_confidence_bounds(nan_conf, min_confidence=0.5) == (
        False,
        "confidence_out_of_bounds",
    )

    out_of_bounds = nan_conf.model_copy(update={"confidence": 1.5})
    assert validate_confidence_bounds(out_of_bounds, min_confidence=0.5) == (
        False,
        "confidence_out_of_bounds",
    )

    # Bajo umbral (válido para Pydantic, rechazado por política)
    low_conf = FunctionResult(
        function_name="detectar_anomalia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        observed_facts=["cpu_spike"],
        confidence=0.35,
    )
    ok_low, reason_low = validate_confidence_bounds(low_conf, min_confidence=0.5)
    assert ok_low is False
    assert reason_low is not None and reason_low.startswith("confidence_below_threshold:")


def test_evidence_and_epistemic_separation_validators() -> None:
    # Tarea de evidencia sin evidence_refs falla
    missing_refs = FunctionResult(
        function_name="analizar_evidencia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
        observed_facts=["puerto 445 abierto"],
        evidence_refs=[],
    )
    assert validate_evidence_grounding(missing_refs) == (False, "missing_evidence_refs")

    # SHA-256 inválido en EvidenceRef falla
    bad_sha = missing_refs.model_copy(
        update={
            "evidence_refs": [
                EvidenceRef(source="nmap_xml", locator="10.0.0.5:445", sha256="not-a-sha256")
            ]
        }
    )
    assert validate_evidence_grounding(bad_sha) == (False, "evidence_ref_invalid_sha256")

    # Hipótesis sin hechos observados falla
    orphan_hyp = FunctionResult(
        function_name="generar_informe",
        profile="full",
        level_used=ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
        observed_facts=[],
        hypotheses=["posible movimiento lateral"],
    )
    assert validate_epistemic_separation(orphan_hyp) == (
        False,
        "hypotheses_without_observed_facts",
    )

    # Nivel 2 / informe exige contraevidencia cuando la política lo pide
    deep_no_counter = FunctionResult(
        function_name="generar_informe",
        profile="full",
        level_used=ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
        observed_facts=["kerberoasting detectado"],
        counter_evidence=[],
    )
    assert validate_epistemic_separation(
        deep_no_counter, require_counter_evidence_on_deep=True
    ) == (False, "missing_counter_evidence_on_deep_reasoning")


def test_runtime_integrity_and_compose_order() -> None:
    fallback_full = FunctionResult(
        function_name="detectar_anomalia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        observed_facts=["score=0.91"],
        payload={
            "manifest_sha256": _valid_sha256(),
            "kernel_bridge": {"backend": "python_fallback", "available": False},
        },
    )
    assert validate_runtime_integrity(
        fallback_full, disallow_fallback_kernel_in_full=True
    ) == (False, "kernel_fallback_disallowed_in_full_profile")

    # En perfil lite no debe bloquear el fallback por esa regla
    fallback_lite = fallback_full.model_copy(update={"profile": "lite"})
    assert validate_runtime_integrity(
        fallback_lite, disallow_fallback_kernel_in_full=True
    ) == (True, None)

    # compose_validators se detiene en el primer fallo
    calls: list[str] = []

    def _v1(_: FunctionResult) -> tuple[bool, str | None]:
        calls.append("v1")
        return False, "first_failure"

    def _v2(_: FunctionResult) -> tuple[bool, str | None]:
        calls.append("v2")
        return True, None

    composed = compose_validators([_v1, _v2])
    assert composed(fallback_full) == (False, "first_failure")
    assert calls == ["v1"]


def test_functions_rejects_ungrounded_result_via_policy() -> None:
    runner = _FixedRunner(
        FunctionResult(
            function_name="analizar_evidencia",
            profile="full",
            level_used=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
            observed_facts=["hallazgo sin respaldo"],
            confidence=0.9,
            evidence_refs=[],
        )
    )
    policy = ValidationPolicy(min_confidence=0.5, require_evidence_refs=True)
    adapters = FunctionAdapters(runner=runner, validation_policy=policy)

    res = analizar_evidencia(
        [{"source": "nmap_xml", "locator": "scan.xml", "sha256": _valid_sha256()}],
        adapters,
    )
    assert res.function_name == "analizar_evidencia"

    runner_low_conf = _FixedRunner(
        FunctionResult(
            function_name="detectar_anomalia",
            profile="full",
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=["anomalia_menor"],
            confidence=0.1,
        )
    )
    adapters_low = FunctionAdapters(
        runner=runner_low_conf,
        validator=build_default_validator(ValidationPolicy(min_confidence=0.7)),
    )
    res_anom = detectar_anomalia({"host": "ws01"}, adapters_low)
    assert res_anom.abstained is True
    assert res_anom.abstention_reason is not None
    assert "confidence_below_threshold" in res_anom.abstention_reason

    # generar_informe abstiene si todos los hallazgos vienen en abstención
    abstained_finding = FunctionResult(
        function_name="detectar_anomalia",
        profile="full",
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        abstained=True,
        abstention_reason="low_confidence",
    )
    report = generar_informe([abstained_finding], adapters_low)
    assert report.abstained is True
    assert report.abstention_reason == "no_verified_findings"
