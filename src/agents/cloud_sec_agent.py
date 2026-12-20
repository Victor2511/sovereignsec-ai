"""Audita postura de infraestructura sin aplicar ni ejecutar configuraciones."""

from src.agents._common import AgentRuntime
from src.agents._domain_documents import map_controls
from src.observability.tracing import document_agent
from src.state.security_state import SecurityState
from src.tools.iac_scanner import IaCParseError, scan_iac


@document_agent("cloud_sec")
def run_cloud_sec(
    state: SecurityState, runtime: AgentRuntime, *, filename: str = "manifest.yaml", source: str | None = None,
) -> SecurityState:
    findings = []
    parse_error = False
    try:
        findings = scan_iac(
            state["sanitized_context"] if source is None else source, filename, aegisdoc=runtime.aegisdoc,
        )
    except IaCParseError:
        parse_error = True
    updated = runtime.complete(
        state, agent="cloud_sec",
        query="ISO 27001 NIST CSF control de acceso mínimo privilegio secretos y configuración segura",
        findings=findings,
    )
    if parse_error:
        updated["errors"].append("cloud_sec: documento de infraestructura no interpretable.")
    map_controls(runtime, findings, updated["artifacts"])
    return updated
