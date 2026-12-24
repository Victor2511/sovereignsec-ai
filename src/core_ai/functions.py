from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol

from .contracts import EvidenceRef, FunctionResult, ReasoningLevel
from .reasoning import BackendRunner, execute_reasoning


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
    allow_gemma26b_fallback: bool = False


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
        validator=adapters.validator,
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
) -> FunctionResult:
    context = dict(telemetry)
    if adapters.anomaly_detector is not None:
        context["onnx_anomaly"] = adapters.anomaly_detector.score(telemetry)

    result = execute_reasoning(
        task="detectar_anomalia",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=adapters.validator,
    )
    result.function_name = "detectar_anomalia"
    result.profile = profile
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
        validator=adapters.validator,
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
    context = {"query": query, "retrieved_controls": hits}

    result = execute_reasoning(
        task="mapear_grc",
        context=context,
        runner=adapters.runner,
        profile=profile,
        requested_level=level,
        allow_gemma26b_fallback=adapters.allow_gemma26b_fallback,
        validator=adapters.validator,
    )
    result.function_name = "mapear_grc"
    result.profile = profile
    if not result.evidence_refs:
        result.evidence_refs = refs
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
        validator=adapters.validator,
    )
    result.function_name = "generar_informe"
    result.profile = profile
    return result
