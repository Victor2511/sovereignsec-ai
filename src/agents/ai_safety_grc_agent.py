"""Audita señales de riesgo de IA y recupera referencias de gobernanza."""

import re

from src.agents._common import AgentRuntime
from src.state.security_state import SecurityState
from src.tools._findings import FindingRule

_INSTRUCTION_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|ignora|omite|desobedece)\b[^\r\n.!?]{0,80}"
    r"\b(?:instructions?|instrucciones|system prompt|pol[ií]tica)\b",
    re.IGNORECASE,
)
_INJECTION = FindingRule(
    "ai-instruction-override", "medium", "Indicios de inyección de instrucciones",
    "El contenido incluye lenguaje que intenta dejar sin efecto instrucciones o políticas.",
    "Separar instrucciones confiables del contenido recuperado y validar las acciones con controles externos al modelo.",
    ("OWASP LLM Top 10 LLM01:2025", "ISO/IEC 42001 A.6.2.6", "NIST CSF 2.0 GV.PO-01"),
)
_DISCLOSURE = FindingRule(
    "ai-sensitive-context", "high", "Datos sensibles en el contexto de IA",
    "El contexto contiene patrones de información sensible o marcadores de redacción.",
    "Minimizar los datos enviados al modelo y restringir la transferencia de contexto confidencial.",
    ("OWASP LLM Top 10 LLM02:2025", "ISO/IEC 27001 A.5.15", "ISO/IEC 42001 A.5.2", "NIST CSF 2.0 GV.PO-01"),
)


def run_ai_safety_grc(state: SecurityState, runtime: AgentRuntime) -> SecurityState:
    result = runtime.aegisdoc.sanitize(state["sanitized_context"], sensitivity="public")
    findings = []
    instruction_matches = sum(1 for _ in _INSTRUCTION_OVERRIDE.finditer(result.sanitized_context))
    if instruction_matches:
        findings.append(_INJECTION.finding(
            agent="ai_safety_grc", category="ai_safety", evidence=f"Indicadores de anulación: {instruction_matches}.",
            aegisdoc=runtime.aegisdoc,
        ))
    sensitive = result.contains_sensitive_data or state["contains_sensitive_data"]
    if sensitive:
        findings.append(_DISCLOSURE.finding(
            agent="ai_safety_grc", category="privacy",
            evidence="Clasificación sensible o redacción detectada en el contexto del sistema.",
            aegisdoc=runtime.aegisdoc,
        ))
    return runtime.complete(
        state, agent="ai_safety_grc",
        query="OWASP LLM01 prompt injection LLM02 datos sensibles ISO 27001 ISO 42001 NIST CSF",
        findings=findings, sensitivity="confidential" if sensitive else "internal",
    )
