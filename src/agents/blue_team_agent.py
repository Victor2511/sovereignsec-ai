"""Correlación SOC y generación local de artefactos de detección."""

import json

import yaml

from src.agents._common import AgentRuntime
from src.state.security_state import SecurityState
from src.tools.network_forensics import AUTH_FAILURE_THRESHOLD, analyze_network_logs


def _sigma_rules() -> str:
    base = {
        "title": "Fallo de autenticación en eventos normalizados",
        "name": "sovereignsec_auth_failure",
        "status": "experimental",
        "logsource": {"category": "authentication"},
        "detection": {"selection": {"event.outcome": "failure"}, "condition": "selection"},
        "level": "low",
    }
    correlation = {
        "title": "Fallos repetidos desde una fuente",
        "status": "experimental",
        "correlation": {
            "type": "event_count",
            "rules": ["sovereignsec_auth_failure"],
            "group-by": ["source.ip"],
            "timespan": "5m",
            "condition": {"gte": AUTH_FAILURE_THRESHOLD},
        },
        "level": "medium",
    }
    return yaml.safe_dump_all((base, correlation), allow_unicode=True, sort_keys=False)


def _yara_rule(domains: tuple[str, ...]) -> str:
    strings = "\n".join(
        f"        $domain_{index} = {json.dumps(domain)} ascii nocase fullword"
        for index, domain in enumerate(domains, start=1)
    )
    return f"rule SovereignSec_Observed_Domains {{\n    strings:\n{strings}\n    condition:\n        any of them\n}}\n"


def run_blue_team(
    state: SecurityState, runtime: AgentRuntime, *, logs: str | None = None,
) -> SecurityState:
    result = analyze_network_logs(
        state["sanitized_context"] if logs is None else logs, aegisdoc=runtime.aegisdoc,
    )
    updated = runtime.complete(
        state, agent="blue_team", query="NIST CSF 2.0 monitoreo de redes autenticación y respuesta a incidentes",
        findings=result.findings, sensitivity="forensic",
    )
    artifacts = updated["artifacts"]
    artifacts.pop("blue_team_sigma_yml", None)
    artifacts.pop("blue_team_yara", None)
    if any(finding["id"] == "soc-auth-failures" for finding in result.findings):
        artifacts["blue_team_sigma_yml"] = _sigma_rules()
    if result.suspicious_domains:
        artifacts["blue_team_yara"] = _yara_rule(result.suspicious_domains)
    return updated
