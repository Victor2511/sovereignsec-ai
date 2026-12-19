"""Agente GRC líder: consolida hallazgos, define estrategia/cumplimiento y compone reportes."""

from hashlib import sha256

from src.agents._common import AgentRuntime
from src.agents._document_skills import append_review, check_coverage, enrich_document, semantic_review
from src.observability.tracing import document_agent
from src.services.report_service import order_findings, render_grc_report
from src.state.security_state import Finding, SecurityState
from src.tools._findings import FindingRule

_GOVERNANCE_GAP = FindingRule(
    "grc-risk-governance-baseline",
    "medium",
    "Seguimiento de gobernanza y alineación de controles",
    "Existen hallazgos técnicos o de seguridad de IA que requieren priorización formal, propietario y evidencia de cumplimiento.",
    "Asignar responsables por dominio (Red Team, Blue Team, AI Safety), establecer SLA de remediación y mapear controles en ISO 27001 / ISO 42001 / NIST CSF 2.0.",
    ("ISO/IEC 27001 A.5.1", "ISO/IEC 42001 A.4.1", "NIST CSF 2.0 GV.RM-01"),
)


@document_agent("grc")
def run_grc(state: SecurityState, runtime: AgentRuntime, *, generate_report: bool = True) -> SecurityState:
    def sanitize(value: str) -> str:
        return runtime.aegisdoc.sanitize(value).sanitized_context

    clean_existing: list[Finding] = []
    for finding in state["findings"]:
        if finding["agent"] == "grc" and finding["id"] == _GOVERNANCE_GAP.id:
            continue  # El resumen propio se vuelve a calcular en cada ejecución.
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

    ordered = order_findings(updated["findings"])
    enrich_document(runtime, "grc", ordered, updated["artifacts"])
    coverage = check_coverage(runtime, clean_existing, updated["artifacts"])
    semantic_review(runtime, "grc", ordered, updated)
    if generate_report:
        return {
            **updated,
            "artifacts": {
                **updated["artifacts"],
                "final_report_md": append_review(
                    render_grc_report(updated, scope_clean, ordered, coverage=coverage), updated["artifacts"], runtime),
            },
        }

    return updated
