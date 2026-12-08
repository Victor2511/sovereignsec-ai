"""Modelado defensivo de amenazas a partir de evidencia suministrada."""

from src.agents._common import AgentRuntime
from src.state.security_state import SecurityState
from src.tools.red_wrappers import review_http_snapshot


def run_red_team(
    state: SecurityState, runtime: AgentRuntime, *, snapshot: str | None = None,
) -> SecurityState:
    findings = review_http_snapshot(
        state["sanitized_context"] if snapshot is None else snapshot,
        target_scope=state["target_scope"], aegisdoc=runtime.aegisdoc,
    )
    return runtime.complete(
        state, agent="red_team", query="OWASP Top 10 controles de acceso CORS y configuraciones inseguras",
        findings=findings,
    )
