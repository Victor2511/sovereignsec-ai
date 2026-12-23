"""Enrutador rápido hacia funciones internas (sin chat multiagente)."""

from core_ai.contracts import FunctionName

def route_intent(artifact_type: str) -> FunctionName:
    normalized = artifact_type.strip().lower()
    if normalized in {"pcap", "sysmon", "volatility", "logs"}:
        return "detectar_anomalia"
    if normalized in {"prompt", "jailbreak", "mcp"}:
        return "evaluar_ai_safety"
    if normalized in {"policy", "iso", "nist", "owasp"}:
        return "mapear_grc"
    if normalized in {"report", "summary"}:
        return "generar_informe"
    return "analizar_evidencia"
