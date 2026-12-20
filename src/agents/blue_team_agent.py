"""Correlación SOC y generación local de artefactos de detección."""

import json

import yaml

from src.agents._common import AgentRuntime
from src.agents._domain_documents import anomalies, timeline
from src.observability.tracing import document_agent
from src.state.security_state import SecurityState
from src.tools.network_forensics import AUTH_FAILURE_THRESHOLD, EGRESS_BYTES_THRESHOLD, analyze_network_logs


def _sigma_rules(finding_ids: set[str]) -> str:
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
    rules = [base, correlation] if "soc-auth-failures" in finding_ids else []
    if "soc-port-scan" in finding_ids:
        rules.append({
            "title": "Posible barrido en eventos forenses normalizados",
            "status": "experimental",
            "logsource": {"category": "network_connection"},
            "detection": {"selection": {"event": "port_scan"}, "condition": "selection"},
            "level": "medium",
        })
    if "soc-high-egress" in finding_ids:
        rules.append({
            "title": "Egreso elevado en eventos forenses normalizados",
            "status": "experimental",
            "logsource": {"category": "network_connection"},
            "detection": {
                "selection": {"event": "flow", "bytes_out|gte": EGRESS_BYTES_THRESHOLD},
                "condition": "selection",
            },
            "level": "high",
        })
    return yaml.safe_dump_all(rules, allow_unicode=True, sort_keys=False)


def _yara_rule(domains: tuple[str, ...]) -> str:
    strings = "\n".join(
        f"        $domain_{index} = {json.dumps(domain)} ascii nocase fullword"
        for index, domain in enumerate(domains, start=1)
    )
    return f"rule SovereignSec_Observed_Domains {{\n    strings:\n{strings}\n    condition:\n        any of them\n}}\n"


def build_detection_artifacts(finding_ids: set[str], domains: tuple[str, ...]) -> dict[str, str]:
    artifacts = {}
    if finding_ids & {"soc-auth-failures", "soc-port-scan", "soc-high-egress"}:
        artifacts["blue_team_sigma_yml"] = _sigma_rules(finding_ids)
    if domains:
        artifacts["blue_team_yara"] = _yara_rule(domains)
    return artifacts


@document_agent("blue_team")
def run_blue_team(
    state: SecurityState, runtime: AgentRuntime, *, logs: str | None = None,
) -> SecurityState:
    result = analyze_network_logs(
        state["sanitized_context"] if logs is None else logs, aegisdoc=runtime.aegisdoc,
    )
    updated = runtime.complete(
        state, agent="blue_team", query="NIST CSF 2.0 monitoreo de redes autenticación y respuesta a incidentes",
        findings=result.findings, sensitivity="forensic",
        analyst_guidance=(
            "Da primero la conclusión verificable. Distingue hechos, inferencias y datos que faltan. "
            "Una solicitud o coincidencia temporal no prueba transferencia, ejecución, causalidad ni autoría. "
            "Usa solo la evidencia suministrada, aparta el tráfico de sistema y propone verificaciones defensivas específicas."
        ),
    )
    artifacts = updated["artifacts"]
    events = state["sanitized_context"] if logs is None else logs
    timeline(runtime, events, artifacts)
    anomalies(runtime, events, artifacts)
    if json.loads(artifacts.get("blue_team_log_anomaly_score", "{}")).get("unavailable"):
        updated["errors"].append("Autoencoder de Blue Team no disponible. Se conservan las reglas.")
    artifacts.pop("blue_team_sigma_yml", None)
    artifacts.pop("blue_team_yara", None)
    finding_ids = {finding["id"] for finding in result.findings}
    artifacts.update(build_detection_artifacts(finding_ids, result.suspicious_domains))
    return updated
