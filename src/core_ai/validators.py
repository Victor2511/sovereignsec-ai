from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Callable, Iterable

from .contracts import FunctionResult, ReasoningLevel

ValidatorResult = tuple[bool, str | None]
ValidatorFn = Callable[[FunctionResult], ValidatorResult]

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_EVIDENCE_REQUIRED_FUNCTIONS = {
    "analizar_evidencia",
    "analizar_evidencia_xml",
    "analizar_evidencia_json",
    "analizar_evidencia_logs",
    "mapear_grc",
}


@dataclass(frozen=True)
class ValidationPolicy:
    """Umbrales deterministas para la compuerta de razonamiento (Fase 4)."""

    min_confidence: float = 0.0
    require_evidence_refs: bool = True
    require_counter_evidence_on_deep: bool = False
    require_manifest_sha256: bool = False
    disallow_fallback_kernel_in_full: bool = False


def validate_abstention_contract(result: FunctionResult) -> ValidatorResult:
    """Garantiza coherencia entre abstención, hechos observados y motivo."""
    if result.abstained:
        reason = (result.abstention_reason or "").strip()
        if not reason:
            return False, "missing_abstention_reason"
        return True, None

    facts = [f.strip() for f in (result.observed_facts or []) if isinstance(f, str) and f.strip()]
    if not facts:
        return False, "missing_observed_facts"
    return True, None


def validate_confidence_bounds(
    result: FunctionResult,
    *,
    min_confidence: float = 0.0,
) -> ValidatorResult:
    """Verifica que confidence sea finito, esté en [0, 1] y cumpla el umbral."""
    conf = getattr(result, "confidence", None)
    if conf is None and isinstance(result.payload, dict):
        conf = result.payload.get("confidence")
    if conf is None:
        return True, None
    try:
        val = float(conf)
    except (TypeError, ValueError):
        return False, "invalid_confidence_type"

    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        return False, "confidence_out_of_bounds"

    if not result.abstained and val < min_confidence:
        return False, f"confidence_below_threshold:{val:.4f}<{min_confidence:.4f}"
    return True, None



def validate_evidence_grounding(
    result: FunctionResult,
    *,
    require_for_evidence_tasks: bool = True,
) -> ValidatorResult:
    """Exige referencias de evidencia verificables cuando el resultado no se abstiene."""
    if result.abstained:
        return True, None

    if require_for_evidence_tasks and result.function_name in _EVIDENCE_REQUIRED_FUNCTIONS:
        if not result.evidence_refs:
            return False, "missing_evidence_refs"

    for ref in result.evidence_refs or []:
        if not (ref.source or "").strip():
            return False, "evidence_ref_missing_source"
        if ref.sha256 is not None and not _SHA256_RE.match(ref.sha256.strip()):
            return False, "evidence_ref_invalid_sha256"

    return True, None


def validate_epistemic_separation(
    result: FunctionResult,
    *,
    require_counter_evidence_on_deep: bool = False,
) -> ValidatorResult:
    """Evita hipótesis huérfanas o informes profundos sin contraevidencia/límites."""
    if result.abstained:
        return True, None

    hypotheses = [h.strip() for h in (result.hypotheses or []) if isinstance(h, str) and h.strip()]
    facts = [f.strip() for f in (result.observed_facts or []) if isinstance(f, str) and f.strip()]
    if hypotheses and not facts:
        return False, "hypotheses_without_observed_facts"

    is_deep = (
        result.level_used == ReasoningLevel.LEVEL_2_DEEP_CORRELATION
        or result.function_name == "generar_informe"
    )
    if require_counter_evidence_on_deep and is_deep:
        counter = [c.strip() for c in (result.counter_evidence or []) if isinstance(c, str) and c.strip()]
        if not counter:
            return False, "missing_counter_evidence_on_deep_reasoning"

    return True, None


def validate_runtime_integrity(
    result: FunctionResult,
    *,
    require_manifest_sha256: bool = False,
    disallow_fallback_kernel_in_full: bool = False,
) -> ValidatorResult:
    """Valida trazabilidad de manifiesto SHA-256 y backend de kernels en payload."""
    if result.abstained:
        return True, None

    payload = result.payload if isinstance(result.payload, dict) else {}

    digest = payload.get("manifest_sha256")
    if digest is not None:
        if not isinstance(digest, str) or not _SHA256_RE.match(digest.strip()):
            return False, "invalid_payload_manifest_sha256"
    elif require_manifest_sha256:
        return False, "missing_payload_manifest_sha256"

    kernel_bridge = payload.get("kernel_bridge")
    if isinstance(kernel_bridge, dict) and disallow_fallback_kernel_in_full and result.profile == "full":
        backend = str(kernel_bridge.get("backend", ""))
        available = bool(kernel_bridge.get("available", False))
        if not available or backend == "python_fallback":
            return False, "kernel_fallback_disallowed_in_full_profile"

    return True, None


def build_default_validator(policy: ValidationPolicy | None = None) -> ValidatorFn:
    """Construye la cadena fail-closed por defecto para FunctionAdapters.validator."""
    cfg = policy or ValidationPolicy()
    validators: list[ValidatorFn] = [
        validate_abstention_contract,
        lambda r: validate_confidence_bounds(r, min_confidence=cfg.min_confidence),
        lambda r: validate_evidence_grounding(r, require_for_evidence_tasks=cfg.require_evidence_refs),
        lambda r: validate_epistemic_separation(
            r,
            require_counter_evidence_on_deep=cfg.require_counter_evidence_on_deep,
        ),
        lambda r: validate_runtime_integrity(
            r,
            require_manifest_sha256=cfg.require_manifest_sha256,
            disallow_fallback_kernel_in_full=cfg.disallow_fallback_kernel_in_full,
        ),
    ]
    return compose_validators(validators)


def compose_validators(validators: Iterable[ValidatorFn]) -> ValidatorFn:
    """Encadena validadores en orden fail-closed; se detiene en el primer fallo."""
    ordered = list(validators)

    def _validate(result: FunctionResult) -> ValidatorResult:
        for fn in ordered:
            ok, reason = fn(result)
            if not ok:
                return False, reason or "validation_failed"
        return True, None

    return _validate
