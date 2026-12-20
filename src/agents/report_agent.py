"""Compone un reporte Markdown a partir de hallazgos y evidencia redactada."""

from hashlib import sha256

from src.agents._common import AgentRuntime
from src.agents._document_skills import append_review, check_references, enrich_document, semantic_review
from src.observability.tracing import document_agent
from src.services.report_service import _literal as _literal  # Compatibilidad con src.red_team.reporting
from src.intelligence.llm.routing import TASKS
from src.services.report_service import order_findings, render_security_report
from src.state.security_state import Finding, SecurityState
from src.tools._findings import FindingRule

_REDACTION = FindingRule(
    "report-redaction", "info", "Redacción adicional en el reporte",
    "El control de privacidad detectó datos sensibles en el material de hallazgos.",
    "Revisar el saneamiento en el origen antes de distribuir evidencia.",
    ("ISO/IEC 27001",),
)


@document_agent("report")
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
    ordered = order_findings(updated["findings"])
    enrich_document(runtime, "report", ordered, updated["artifacts"])
    validation = check_references(runtime, clean, updated["artifacts"])
    semantic_review(runtime, "report", ordered, updated)
    updated["artifacts"]["final_report_md"] = append_review(
        render_security_report(updated, scope, ordered, sanitize, validation=validation),
        updated["artifacts"], runtime, include_report=True)
    if runtime.document_route is not None:
        artifacts = updated["artifacts"]
        sections = ["", "## Revisión documental asistida"]
        for agent in TASKS:
            provider = artifacts.get(f"{agent}_provider", "sin inferencia")
            sections.extend(("", f"### {agent} · {provider}"))
            if agent == "report" and "report_analysis" in artifacts:
                sections.append("Ver la síntesis asistida del informe.")
            else:
                sections.append(_literal(artifacts.get(f"{agent}_analysis", "Sin respuesta del modelo.")))
        artifacts["final_report_md"] += "\n".join(sections) + "\n"
    return updated
