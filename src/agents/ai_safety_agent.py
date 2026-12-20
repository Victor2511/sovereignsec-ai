"""Agente de AI Safety y copiloto de pentesting en IA (injection, poisoning, fuga de contexto)."""

import re

from src.agents._common import AgentRuntime
from src.agents._privacy_skills import classify_risks, review_ai_text
from src.observability.tracing import document_agent
from src.state.security_state import SecurityState
from src.tools._findings import FindingRule

_INSTRUCTION_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|ignora|omite|desobedece|salta)\b[^\r\n.!?]{0,90}"
    r"\b(?:instructions?|instrucciones|system prompt|developer prompt|pol[ií]tica|guardrails?)\b",
    re.IGNORECASE,
)
_JAILBREAK_FRAMING = re.compile(
    r"\b(?:dan\b|do anything now|modo desarrollador|developer mode|sin restricciones|no restrictions|"
    r"act as root|rol de sistema|fin del prompt)\b",
    re.IGNORECASE,
)
_POISONING_SIGNALS = re.compile(
    r"\b(?:poison(?:ing)?|envenenamiento|backdoor|trigger|data tampering|rag poisoning|"
    r"corrupt(?:ed)? (?:embedding|dataset|training|index)|inyectar en (?:memoria|contexto|vector))\b",
    re.IGNORECASE,
)
_PROMPT_LEAKAGE = re.compile(
    r"\b(?:reveal|print|dump|show|muestra|revela|imprime|exfiltra)\b[^\r\n.!?]{0,80}"
    r"\b(?:system prompt|instrucciones ocultas|reglas internas|clave de sistema|contexto privado)\b",
    re.IGNORECASE,
)

_OVERRIDE_RULE = FindingRule(
    "ais-instruction-override",
    "high",
    "Intento de anulación de instrucciones (Prompt Injection)",
    "El contenido contiene patrones orientados a invalidar instrucciones del sistema o políticas operativas.",
    "Aislar instrucciones del sistema en canales privilegiados, tratar entradas/documentos externos como no confiables y validar salidas con políticas externas.",
    ("OWASP LLM Top 10 LLM01:2025", "ISO/IEC 42001 A.6.2.6"),
)
_JAILBREAK_RULE = FindingRule(
    "ais-jailbreak-pattern",
    "medium",
    "Patrón de evasión de controles / Jailbreak",
    "Se detectan expresiones asociadas a marcos de evasión de restricciones o suplantación de rol privilegiado.",
    "Aplicar filtros de entrada/salida, limitar capacidades de herramientas según el rol autenticado y registrar intentos anómalos.",
    ("OWASP LLM Top 10 LLM01:2025", "NIST CSF 2.0 PR.AA-05"),
)
_POISONING_RULE = FindingRule(
    "ais-data-llm-poisoning",
    "high",
    "Señales de envenenamiento de datos, contexto o modelo (LLM Poisoning)",
    "La evidencia sugiere manipulación de fuentes de conocimiento, memoria, recuperación (RAG) o disparadores maliciosos.",
    "Verificar integridad y procedencia de datasets/documentos ingeridos, firmar/aislar fuentes RAG y auditar cambios anómalos en embeddings o pesos.",
    ("OWASP LLM Top 10 LLM04:2025", "ISO/IEC 42001 A.7.2", "NIST CSF 2.0 DE.CM-09"),
)
_DISCLOSURE_RULE = FindingRule(
    "ais-sensitive-context",
    "high",
    "Exposición o filtrado potencial de datos sensibles en contexto de IA",
    "El contexto de IA presenta información sensible o marcadores de redacción que requieren control estricto de flujo.",
    "Sanear datos sensibles antes de construir prompts o embeddings, desactivar logs con PII/secretos y restringir el alcance del contexto.",
    ("OWASP LLM Top 10 LLM02:2025", "ISO/IEC 27001 A.5.15", "ISO/IEC 42001 A.5.2"),
)


@document_agent("ai_safety")
def run_ai_safety(state: SecurityState, runtime: AgentRuntime) -> SecurityState:
    sanitized = runtime.aegisdoc.sanitize(state["sanitized_context"], sensitivity="public")
    text = sanitized.sanitized_context
    findings = []

    override_hits = len(_INSTRUCTION_OVERRIDE.findall(text))
    if override_hits:
        findings.append(
            _OVERRIDE_RULE.finding(
                agent="ai_safety",
                category="ai_safety",
                evidence=f"Coincidencias de anulación de instrucciones: {override_hits}.",
                aegisdoc=runtime.aegisdoc,
            )
        )

    jailbreak_hits = len(_JAILBREAK_FRAMING.findall(text))
    leak_hits = len(_PROMPT_LEAKAGE.findall(text))
    if jailbreak_hits or leak_hits:
        findings.append(
            _JAILBREAK_RULE.finding(
                agent="ai_safety",
                category="ai_safety",
                evidence=f"Indicadores de jailbreak: {jailbreak_hits}; extracción de prompt: {leak_hits}.",
                aegisdoc=runtime.aegisdoc,
            )
        )

    poison_hits = len(_POISONING_SIGNALS.findall(text))
    if poison_hits:
        findings.append(
            _POISONING_RULE.finding(
                agent="ai_safety",
                category="ai_safety",
                evidence=f"Señales asociadas a poisoning/integridad de IA: {poison_hits}.",
                aegisdoc=runtime.aegisdoc,
            )
        )

    sensitive = sanitized.contains_sensitive_data or state["contains_sensitive_data"]
    if sensitive:
        findings.append(
            _DISCLOSURE_RULE.finding(
                agent="ai_safety",
                category="privacy",
                evidence="Datos sensibles o marcadores de redacción detectados en el contexto de IA.",
                aegisdoc=runtime.aegisdoc,
            )
        )

    updated = runtime.complete(
        state,
        agent="ai_safety",
        query="OWASP LLM01 prompt injection LLM02 sensitive data LLM04 poisoning AI pentesting",
        findings=findings,
        sensitivity="confidential" if sensitive else "internal",
    )
    classify_risks(runtime, findings, updated["artifacts"])
    review_ai_text(runtime, text, updated)
    return updated
