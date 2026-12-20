"""Composición de informes Markdown a partir de resultados ya saneados."""

from collections import Counter
from collections.abc import Callable
from html import escape
import re

from src.skills.grc.evidence_coverage import Coverage
from src.skills.report.validate_references import ReferenceValidation
from src.state.security_state import Finding, SecurityState

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_LABELS = {
    "critical": "crítica",
    "high": "alta",
    "medium": "media",
    "low": "baja",
    "info": "informativa",
}

def order_findings(findings: list[Finding]) -> list[Finding]:
    """Conserva el orden relativo de los hallazgos de igual severidad."""
    return sorted(findings, key=lambda item: _SEVERITIES.index(item["severity"]))


def _literal(text: str) -> str:
    plain = " ".join(text.split())
    return re.sub(r"([\\\[\]\x60*_!~])", r"\\\1", escape(plain))


def _clean_md_block(text: str) -> str:
    """Limpia HTML peligroso y saltos excesivos preservando Markdown válido (tablas, listas, encabezados)."""
    cleaned = re.sub(r"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", text)
    cleaned = cleaned.replace("&lt;br&gt;", " ").replace("<br>", " ")
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def render_grc_report(
    state: SecurityState, scope_clean: str, ordered: list[Finding], *, coverage: Coverage | None = None,
) -> str:
    counts = Counter(finding["severity"] for finding in ordered)
    by_category = Counter(finding["category"] for finding in ordered)
    lines = [
        "# Informe ejecutivo y técnico · GRC Lead",
        "",
        "## Resumen ejecutivo",
        "",
        f"- Alcance evaluado: {_literal(scope_clean)}",
        f"- Perfil: {state['profile']}",
        f"- Total de hallazgos consolidados: {len(ordered)}",
    ]
    lines.extend(
        f"- Severidad {_SEVERITY_LABELS[level]}: {counts[level]}"
        for level in _SEVERITIES
        if counts[level]
    )
    if by_category:
        breakdown = ", ".join(f"{cat}: {cnt}" for cat, cnt in sorted(by_category.items()))
        lines.append(f"- Distribución por área/categoría: {_literal(breakdown)}")

    priorities = state["artifacts"].get("grc_summary")
    if priorities:
        lines.extend(("", "### Hallazgos prioritarios", ""))
        lines.extend(f"- {_literal(entry)}" for entry in priorities.splitlines())

    if coverage and (coverage.total or coverage.unmapped):
        lines.extend(("", "### Cobertura documental", ""))
        if coverage.total:
            lines.append(f"- Referencias con evidencia registrada: {coverage.covered} de {coverage.total}.")
        if coverage.missing:
            lines.append(f"- Sin evidencia registrada: {_literal(', '.join(coverage.missing))}.")
        if coverage.unmapped:
            lines.append(f"- Hallazgos sin marco o control asociado: {len(coverage.unmapped)}.")

    summary = state["artifacts"].get("grc_analysis") or state["artifacts"].get("report_analysis")
    if summary:
        lines.extend(("", "## Estrategia y síntesis GRC", "", _clean_md_block(summary)))

    lines.extend(("", "## Hallazgos consolidados", ""))
    if not ordered:
        lines.append("No se registraron hallazgos en la evaluación actual.")
    for idx, finding in enumerate(ordered, start=1):
        lines.extend(
            (
                f"### {idx}. {_literal(finding['title'])}",
                "",
                f"- Agente / Área: `{finding['agent']}` ({finding['category']})",
                f"- Severidad: {_SEVERITY_LABELS[finding['severity']]}",
                f"- Observación: {_literal(finding['description'])}",
                f"- Evidencia saneada: {_literal(finding['evidence_sanitized'])}",
                f"- Remediación: {_literal(finding['remediation'])}",
                f"- Marcos: {_literal(', '.join(finding['frameworks']))}",
                "",
            )
        )

    if state["retrieved_controls"]:
        lines.extend(("", "## Controles y marcos de referencia", ""))
        lines.extend(f"- {_literal(control)}" for control in state["retrieved_controls"])

    if state["errors"]:
        lines.extend(("", "## Limitaciones de la ejecución", ""))
        lines.extend(f"- {_literal(err)}" for err in state["errors"])

    return "\n".join(lines).rstrip() + "\n"


def render_security_report(
    updated: SecurityState, scope: str, ordered: list[Finding], sanitize: Callable[[str], str],
    *, validation: ReferenceValidation | None = None,
) -> str:
    counts = Counter(finding["severity"] for finding in ordered)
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
    if validation:
        checks = (
            ("Identificador ausente", validation.missing_ids),
            ("Identificador repetido", validation.duplicate_ids),
            ("Referencia ausente o vacía", validation.missing_references),
            ("Referencia repetida en el mismo hallazgo", validation.duplicate_references),
        )
        issues = [f"- {label}: {len(rows)}." for label, rows in checks if rows]
        if issues:
            lines.extend(("", "### Referencias por revisar", "", *issues))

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
    return "\n".join(lines).rstrip() + "\n"
