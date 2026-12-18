"""Compone un reporte Markdown a partir de hallazgos y evidencia redactada."""

import re
from collections import Counter
from hashlib import sha256
from html import escape

from src.agents._common import AgentRuntime
from src.agents._document_skills import enrich_document
from src.state.security_state import Finding, SecurityState
from src.tools._findings import FindingRule

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_LABELS = {
    "critical": "crítica", "high": "alta", "medium": "media", "low": "baja", "info": "informativa",
}
_REDACTION = FindingRule(
    "report-redaction", "info", "Redacción adicional en el reporte",
    "El control de privacidad detectó datos sensibles en el material de hallazgos.",
    "Revisar el saneamiento en el origen antes de distribuir evidencia.",
    ("ISO/IEC 27001",),
)


def _literal(text: str) -> str:
    """Presenta texto como dato sin interpretar HTML, vínculos o estilos Markdown."""
    plain = " ".join(text.split())
    return re.sub(r"([\\\[\]\x60*_!~])", r"\\\1", escape(plain))


def run_report(state: SecurityState, runtime: AgentRuntime) -> SecurityState:
    def sanitize(value: str) -> str:
        return runtime.aegisdoc.sanitize(value).sanitized_context

    clean: list[Finding] = []
    for finding in state["findings"]:
        identifier = finding["id"]
        if sanitize(identifier) != identifier:
            identifier = f"redacted-{sha256(identifier.encode('utf-8')).hexdigest()}"
        clean.append({
            **finding,
            "id": identifier,
            "agent": sanitize(finding["agent"]),
            "title": sanitize(finding["title"]),
            "description": sanitize(finding["description"]),
            "evidence_sanitized": sanitize(finding["evidence_sanitized"]),
            "remediation": sanitize(finding["remediation"]),
            "frameworks": [sanitize(framework) for framework in finding["frameworks"]],
        })
    changes = sum(before != after for before, after in zip(state["findings"], clean))
    report_findings = [
        _REDACTION.finding(
            agent="report", category="privacy", evidence=f"Hallazgos saneados en la revisión final: {changes}.",
            aegisdoc=runtime.aegisdoc,
        )
    ] if changes else []
    scope = sanitize(state["target_scope"])
    updated = runtime.complete(
        {**state, "findings": clean},
        agent="report", query="ISO 27001 NIST CSF priorización de riesgos y remediación",
        findings=report_findings, summarize_all=True,
    )
    counts = Counter(finding["severity"] for finding in updated["findings"])
    ordered = sorted(updated["findings"], key=lambda finding: _SEVERITIES.index(finding["severity"]))
    enrich_document(runtime, "report", ordered, updated["artifacts"])
    lines = [
        "# Informe de seguridad", "", "## Resumen ejecutivo", "",
        f"- Alcance evaluado: {_literal(scope)}",
        f"- Perfil: {updated['profile']}",
        f"- Total de hallazgos: {len(ordered)}",
    ]
    lines.extend(f"- Severidad {_SEVERITY_LABELS[level]}: {counts[level]}" for level in _SEVERITIES if counts[level])
    priorities = updated["artifacts"].get("report_summary")
    if priorities:
        lines.extend(("", "### Hallazgos prioritarios", ""))
        lines.extend(f"- {_literal(entry)}" for entry in priorities.splitlines())
    summary = updated["artifacts"].get("report_analysis")
    if summary:
        lines.extend(("", "### Síntesis asistida", "", f"> {_literal(summary)}"))
    lines.extend(("", "## Anexo técnico", ""))
    if not ordered:
        lines.append("No se registraron hallazgos con la evidencia analizada.")
    for index, finding in enumerate(ordered, start=1):
        lines.extend((
            f"### {index}. {_literal(finding['title'])}", "",
            f"- Severidad: {_SEVERITY_LABELS[finding['severity']]}",
            f"- Observación: {_literal(finding['description'])}",
            f"- Evidencia: {_literal(finding['evidence_sanitized'])}",
            f"- Remediación: {_literal(finding['remediation'])}",
            f"- Marcos: {_literal(', '.join(finding['frameworks']))}", "",
        ))
    if updated["retrieved_controls"]:
        lines.extend(("", "## Controles de referencia", ""))
        lines.extend(f"- {_literal(control)}" for control in updated["retrieved_controls"])
    if updated["errors"]:
        lines.extend(("", "## Limitaciones de la ejecución", ""))
        lines.extend(f"- {_literal(sanitize(error))}" for error in updated["errors"])
    updated["artifacts"]["final_report_md"] = "\n".join(lines).rstrip() + "\n"
    return updated
