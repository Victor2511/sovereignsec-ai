"""Agente GRC líder: consolida hallazgos, define estrategia/cumplimiento y compone reportes."""

from collections import Counter
from hashlib import sha256
from html import escape
import re

from src.agents._common import AgentRuntime
from src.agents._document_skills import enrich_document
from src.state.security_state import Finding, SecurityState
from src.tools._findings import FindingRule

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_LABELS = {
    "critical": "crítica",
    "high": "alta",
    "medium": "media",
    "low": "baja",
    "info": "informativa",
}

_GOVERNANCE_GAP = FindingRule(
    "grc-risk-governance-baseline",
    "medium",
    "Seguimiento de gobernanza y alineación de controles",
    "Existen hallazgos técnicos o de seguridad de IA que requieren priorización formal, propietario y evidencia de cumplimiento.",
    "Asignar responsables por dominio (Red Team, Blue Team, AI Safety), establecer SLA de remediación y mapear controles en ISO 27001 / ISO 42001 / NIST CSF 2.0.",
    ("ISO/IEC 27001 A.5.1", "ISO/IEC 42001 A.4.1", "NIST CSF 2.0 GV.RM-01"),
)


def _literal(text: str) -> str:
    plain = " ".join(text.split())
    return re.sub(r"([\\\[\]\x60*_!~])", r"\\\1", escape(plain))


def _clean_md_block(text: str) -> str:
    """Limpia HTML peligroso y saltos excesivos preservando Markdown válido (tablas, listas, encabezados)."""
    cleaned = re.sub(r"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", text)
    cleaned = cleaned.replace("&lt;br&gt;", " ").replace("<br>", " ")
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _build_markdown_report(state: SecurityState, scope_clean: str, ordered: list[Finding]) -> str:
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


def run_grc(state: SecurityState, runtime: AgentRuntime, *, generate_report: bool = True) -> SecurityState:
    def sanitize(value: str) -> str:
        return runtime.aegisdoc.sanitize(value).sanitized_context

    clean_existing: list[Finding] = []
    for finding in state["findings"]:
        identifier = finding["id"]
        if sanitize(identifier) != identifier:
            identifier = f"redacted-{sha256(identifier.encode('utf-8')).hexdigest()}"
        clean_existing.append(
            {
                **finding,
                "id": identifier,
                "agent": sanitize(finding["agent"]),
                "title": sanitize(finding["title"]),
                "description": sanitize(finding["description"]),
                "evidence_sanitized": sanitize(finding["evidence_sanitized"]),
                "remediation": sanitize(finding["remediation"]),
                "frameworks": [sanitize(fw) for fw in finding["frameworks"]],
            }
        )

    grc_findings: list[Finding] = []
    if clean_existing:
        high_or_crit = sum(1 for f in clean_existing if f["severity"] in ("critical", "high"))
        grc_findings.append(
            _GOVERNANCE_GAP.finding(
                agent="grc",
                category="grc",
                evidence=(
                    f"Hallazgos consolidados: {len(clean_existing)} "
                    f"(críticos/altos: {high_or_crit}). Requiere plan de tratamiento y cumplimiento."
                ),
                aegisdoc=runtime.aegisdoc,
            )
        )

    scope_clean = sanitize(state["target_scope"])
    updated = runtime.complete(
        {**state, "findings": clean_existing},
        agent="grc",
        query="ISO 27001 ISO 42001 NIST CSF 2.0 OWASP gobernanza cumplimiento estrategia remediación",
        findings=grc_findings,
        summarize_all=True,
    )

    ordered = sorted(
        updated["findings"],
        key=lambda item: _SEVERITIES.index(item["severity"]),
    )
    enrich_document(runtime, "grc", ordered, updated["artifacts"])
    if generate_report:
        return {
            **updated,
            "artifacts": {
                **updated["artifacts"],
                "final_report_md": _build_markdown_report(updated, scope_clean, ordered),
            },
        }

    return updated
