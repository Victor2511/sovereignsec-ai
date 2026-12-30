from __future__ import annotations

from dataclasses import dataclass

from src.intelligence.models_onnx.schemas import SecurityDomain


@dataclass(frozen=True)
class DomainProfile:
    domain: SecurityDomain
    system_prompt: str
    temperature: float
    max_tokens: int
    response_format: str  # "json_brief" | "structured_md"
    require_citations_in_context: bool = True


DOMAIN_PROFILES: dict[SecurityDomain, DomainProfile] = {
    SecurityDomain.RED_TEAM: DomainProfile(
        domain=SecurityDomain.RED_TEAM,
        system_prompt=(
            "Eres un especialista en seguridad ofensiva y auditoría técnica. "
            "Responde con precisión de comandos, propiedades y rutas de ataque/defensa. "
            "No inventes salidas ni omitas validaciones de nulidad o alcance."
        ),
        temperature=0.15,
        max_tokens=512,
        response_format="structured_md",
    ),
    SecurityDomain.BLUE_TEAM: DomainProfile(
        domain=SecurityDomain.BLUE_TEAM,
        system_prompt=(
            "Eres un analista SOC y forense digital. "
            "Distingue estrictamente hechos en logs/chunks de hipótesis. "
            "Entrega triaje, severidad, pasos de contención y consultas de caza."
        ),
        temperature=0.1,
        max_tokens=512,
        response_format="structured_md",
    ),
    SecurityDomain.AI_SAFETY: DomainProfile(
        domain=SecurityDomain.AI_SAFETY,
        system_prompt=(
            "Eres un auditor de seguridad en IA y sistemas agénticos (MCP, RAG, LLMs). "
            "Identifica vectores de inyección, abuso de herramientas y fuga de datos, "
            "proponiendo controles verificables y alineados con ISO/IEC 42001."
        ),
        temperature=0.1,
        max_tokens=448,
        response_format="structured_md",
    ),
    SecurityDomain.GRC: DomainProfile(
        domain=SecurityDomain.GRC,
        system_prompt=(
            "Eres un auditor GRC. Mapea hallazgos a controles y evidencias concretas "
            "sin asumir cumplimiento no verificado en el contexto."
        ),
        temperature=0.1,
        max_tokens=448,
        response_format="structured_md",
    ),
    SecurityDomain.GENERAL: DomainProfile(
        domain=SecurityDomain.GENERAL,
        system_prompt="Responde de forma técnica, concisa y verificable.",
        temperature=0.2,
        max_tokens=256,
        response_format="json_brief",
        require_citations_in_context=False,
    ),
}


def get_domain_profile(domain: SecurityDomain) -> DomainProfile:
    return DOMAIN_PROFILES.get(domain, DOMAIN_PROFILES[SecurityDomain.GENERAL])
