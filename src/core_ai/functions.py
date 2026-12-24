from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol, Sequence

from .contracts import EvidenceRef, FunctionResult, ReasoningLevel
from .reasoning import BackendRunner, execute_reasoning
from .validators import ValidationPolicy, ValidatorFn, build_default_validator


class AnomalyDetector(Protocol):
    def score(self, telemetry: dict[str, Any]) -> dict[str, Any]: ...


class SafetyClassifier(Protocol):
    def evaluate(self, text: str, metadata: dict[str, Any]) -> dict[str, Any]: ...


class NormativeRetriever(Protocol):
    def retrieve(self, query: str, top_k: int = 5) -> list[dict[str, Any]]: ...


@dataclass
class FunctionAdapters:
    """Adaptadores inyectables para mantener functions.py desacoplado de IO/ONNX."""

    runner: BackendRunner
    anomaly_detector: AnomalyDetector | None = None
    safety_classifier: SafetyClassifier | None = None
    retriever: NormativeRetriever | None = None
    validator: Callable[[FunctionResult], tuple[bool, str | None]] | None = None
    validation_policy: ValidationPolicy | None = None
    allow_gemma26b_fallback: bool = False
    kernel_bridge: Any | None = None


def _resolve_validator(adapters: FunctionAdapters) -> ValidatorFn | None:
    if adapters.validator is not None:
        return adapters.validator
    if adapters.validation_policy is not None:
        return build_default_validator(adapters.validation_policy)
    return None


def _attach_kernel_payload(result: FunctionResult, context: dict[str, Any]) -> None:
    payload = dict(result.payload) if isinstance(result.payload, dict) else {}
    if "kernel_bridge" in context and "kernel_bridge" not in payload:
        payload["kernel_bridge"] = context["kernel_bridge"]
    if "kernel_similarity" in context and "kernel_similarity" not in payload:
        payload["kernel_similarity"] = context["kernel_similarity"]
    if payload:
        result.payload = payload


def _get_kernel_bridge(adapters: FunctionAdapters) -> Any:
    if adapters.kernel_bridge is not None:
        return adapters.kernel_bridge
    from src.intelligence.kernels_bridge import NativeKernelBridge

    bridge = NativeKernelBridge()
    adapters.kernel_bridge = bridge
    return bridge


def _kernel_status_dict(bridge: Any) -> dict[str, Any]:
    status = getattr(bridge, "status", None)
    if status is None:
        return {"available": False, "backend": "unknown", "library_path": None, "load_error": None}
    lib_path = getattr(status, "library_path", None)
    return {
        "available": bool(getattr(status, "available", False)),
        "backend": str(getattr(status, "backend", "unknown")),
        "library_path": str(lib_path) if lib_path is not None else None,
        "load_error": getattr(status, "load_error", None),
    }


def _compute_vector_metrics(
    bridge: Any,
    query_vec: Sequence[float] | None,
    candidate_vecs: list[dict[str, Any]] | None,
) -> dict[str, Any] | None:
    if not query_vec or not candidate_vecs:
        return None
    scored: list[dict[str, Any]] = []
    for idx, entry in enumerate(candidate_vecs):
        vec = entry.get("embedding") if isinstance(entry, dict) else None
        if not isinstance(vec, Sequence) or len(vec) != len(query_vec):
            continue
        entry_id = str(entry.get("id", entry.get("control_id", idx)))
        scored.append(
            {
                "id": entry_id,
                "dot_f32": float(bridge.dot_f32(query_vec, vec)),
                "cosine_f32": float(bridge.cosine_f32(query_vec, vec)),
            }
        )
    scored.sort(key=lambda item: item["cosine_f32"], reverse=True)
    return {
        "kernel_status": _kernel_status_dict(bridge),
        "candidates_scored": len(scored),
        "scores": scored,
    }


def _record_kernel_audit(
    adapters: FunctionAdapters,
    explicit_audit_db: Any,
    *,
    task: str,
    profile: str,
    level: ReasoningLevel,
    context: dict[str, Any],
) -> None:
    db = explicit_audit_db or getattr(adapters.runner, "audit_db", None)
    if db is not None and hasattr(db, "log_kernel_bridge_audit"):
        db.log_kernel_bridge_audit(
            task=task,
            profile=profile,
            level=int(level),
            kernel_bridge=context.get("kernel_bridge"),
            kernel_similarity=context.get("kernel_similarity"),
        )


def _sanitize_telemetry_items(
    items: list[dict[str, Any]],
    *,
    mask_ipv4: bool = False,
) -> list[dict[str, Any]]:
    from src.storage.native_bridge import native_redact_text

    sanitized: list[dict[str, Any]] = []
    for item in items:
        copied = dict(item)
        summary = copied.get("summary")
        if isinstance(summary, str) and summary:
            red = native_redact_text(summary, mask_ipv4=mask_ipv4)
            if not red.get("abstained"):
                copied["summary"] = red["redacted_text"]
                copied["redaction_findings"] = int(red.get("findings_count", 0))
        sanitized.append(copied)
    return sanitized


def analizar_evidencia(
    evidence_items: list[dict[str, Any]],
    adapters: FunctionAdapters,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
) -> FunctionResult:
    if not evidence_items:
        return FunctionResult(
            function_name="analizar_evidencia",
            profile=profile,
            level_used=level,
            abstained=True,
            abstention_reason="empty_evidence_input",
        )

    refs = [
        EvidenceRef(
            source=str(item.get("source", "unknown")),
            locator=str(item.get("locator", "")),
            sha256=item.get("sha256"),
        )
        for item in evidence_items
    ]
    context = {"items": evidence_items, "evidence_refs": [r.model_dump() for r in refs]}

    result = execute_reasoning(
        task="analizar_evidencia",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=_resolve_validator(adapters),
    )
    result.function_name = "analizar_evidencia"
    result.profile = profile
    if not result.evidence_refs:
        result.evidence_refs = refs
    return result


def analizar_evidencia_xml(
    xml_content: str,
    adapters: FunctionAdapters,
    *,
    audit_db: Any = None,
    source: str = "nmap_xml",
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
) -> FunctionResult:
    from src.storage.native_bridge import services_xml_to_evidence_refs

    refs, items = services_xml_to_evidence_refs(
        xml_content,
        source=source,
        audit_db=audit_db,
        profile=profile,
        level=int(level),
        fail_closed=True,
    )
    result = analizar_evidencia(items, adapters, profile=profile, level=level)
    if not result.evidence_refs:
        result.evidence_refs = refs
    return result


def analizar_evidencia_json(
    raw_json: str,
    adapters: FunctionAdapters,
    *,
    audit_db: Any = None,
    source: str = "bloodhound_json",
    max_items: int = 256,
    mask_ipv4: bool = False,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
) -> FunctionResult:
    from src.storage.native_bridge import json_findings_to_evidence_refs

    refs, items = json_findings_to_evidence_refs(
        raw_json,
        source=source,
        max_items=max_items,
        audit_db=audit_db,
        profile=profile,
        level=int(level),
        fail_closed=True,
    )
    safe_items = _sanitize_telemetry_items(items, mask_ipv4=mask_ipv4)
    result = analizar_evidencia(safe_items, adapters, profile=profile, level=level)
    if not result.evidence_refs:
        result.evidence_refs = refs
    return result


def analizar_evidencia_logs(
    raw_logs: str,
    adapters: FunctionAdapters,
    *,
    audit_db: Any = None,
    source: str = "sysmon_logs",
    max_lines: int = 1024,
    mask_ipv4: bool = False,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
) -> FunctionResult:
    from src.storage.native_bridge import log_lines_to_evidence_refs

    refs, items = log_lines_to_evidence_refs(
        raw_logs,
        source=source,
        max_lines=max_lines,
        audit_db=audit_db,
        profile=profile,
        level=int(level),
        fail_closed=True,
    )
    safe_items = _sanitize_telemetry_items(items, mask_ipv4=mask_ipv4)
    result = analizar_evidencia(safe_items, adapters, profile=profile, level=level)
    if not result.evidence_refs:
        result.evidence_refs = refs
    return result


def detectar_anomalia(
    telemetry: dict[str, Any],
    adapters: FunctionAdapters,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_0_DETERMINISTIC,
    *,
    audit_db: Any = None,
) -> FunctionResult:
    context = dict(telemetry)
    if adapters.anomaly_detector is not None:
        context["onnx_anomaly"] = adapters.anomaly_detector.score(telemetry)

    bridge = _get_kernel_bridge(adapters)
    context["kernel_bridge"] = _kernel_status_dict(bridge)

    query_vec = telemetry.get("embedding")
    baseline_vec = telemetry.get("baseline_embedding")
    if (
        isinstance(query_vec, Sequence)
        and isinstance(baseline_vec, Sequence)
        and len(query_vec) == len(baseline_vec)
        and len(query_vec) > 0
    ):
        context["kernel_similarity"] = {
            "dot_f32": float(bridge.dot_f32(query_vec, baseline_vec)),
            "cosine_f32": float(bridge.cosine_f32(query_vec, baseline_vec)),
        }

    _record_kernel_audit(
        adapters,
        audit_db,
        task="detectar_anomalia",
        profile=profile,
        level=level,
        context=context,
    )

    result = execute_reasoning(
        task="detectar_anomalia",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=_resolve_validator(adapters),
    )
    result.function_name = "detectar_anomalia"
    result.profile = profile
    _attach_kernel_payload(result, context)
    return result


def evaluar_ai_safety(
    content: str,
    adapters: FunctionAdapters,
    metadata: dict[str, Any] | None = None,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_0_DETERMINISTIC,
) -> FunctionResult:
    meta = metadata or {}
    context = {"content": content, "metadata": meta}
    if adapters.safety_classifier is not None:
        context["onnx_safety"] = adapters.safety_classifier.evaluate(content, meta)

    result = execute_reasoning(
        task="evaluar_ai_safety",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=_resolve_validator(adapters),
    )
    result.function_name = "evaluar_ai_safety"
    result.profile = profile
    return result


def mapear_grc(
    query: str,
    adapters: FunctionAdapters,
    top_k: int = 5,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
    *,
    query_embedding: Sequence[float] | None = None,
    audit_db: Any = None,
) -> FunctionResult:
    hits = adapters.retriever.retrieve(query, top_k=top_k) if adapters.retriever is not None else []
    refs = [
        EvidenceRef(
            source=str(h.get("framework", "normative_rag")),
            locator=str(h.get("control_id", h.get("id", ""))),
            sha256=h.get("sha256"),
        )
        for h in hits
    ]

    bridge = _get_kernel_bridge(adapters)
    vector_metrics = _compute_vector_metrics(bridge, query_embedding, hits)

    context: dict[str, Any] = {
        "query": query,
        "retrieved_controls": hits,
        "kernel_bridge": _kernel_status_dict(bridge),
    }
    if vector_metrics is not None:
        context["kernel_similarity"] = vector_metrics

    _record_kernel_audit(
        adapters,
        audit_db,
        task="mapear_grc",
        profile=profile,
        level=level,
        context=context,
    )

    result = execute_reasoning(
        task="mapear_grc",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=_resolve_validator(adapters),
    )
    result.function_name = "mapear_grc"
    result.profile = profile
    if not result.evidence_refs:
        result.evidence_refs = refs
    _attach_kernel_payload(result, context)
    return result


def generar_informe(
    findings: list[FunctionResult],
    adapters: FunctionAdapters,
    profile: Literal["full", "lite"] = "full",
    level: ReasoningLevel = ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
) -> FunctionResult:
    valid_findings = [f for f in findings if not f.abstained]
    if not valid_findings:
        return FunctionResult(
            function_name="generar_informe",
            profile=profile,
            level_used=level,
            abstained=True,
            abstention_reason="no_verified_findings",
            counter_evidence=["Todos los hallazgos previos fueron descartados o quedaron en abstención."],
        )

    effective_level = (
        ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS
        if profile == "lite" and level == ReasoningLevel.LEVEL_2_DEEP_CORRELATION
        else level
    )
    context = {
        "findings": [f.model_dump() for f in valid_findings],
        "abstained_count": len(findings) - len(valid_findings),
    }

    result = execute_reasoning(
        task="generar_informe",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=effective_level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=_resolve_validator(adapters),
    )
    result.function_name = "generar_informe"
    result.profile = profile
    return result
