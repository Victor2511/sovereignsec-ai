"""Presentación de estadísticas tipadas sin mostrar valores de sesiones antiguas."""

from pydantic import ValidationError

from src.skills.aegis.redaction_summary import RedactionSummary
from src.skills.ai_safety.risk_classification import RiskClassification

_CATEGORIES = {
    "email": "correo", "ipv4_private": "IPv4 privada", "ipv6_internal": "IPv6 interna",
    "api_key_or_token": "secreto", "cedula_ve": "cédula", "private_key": "clave privada",
    "phone": "teléfono", "address": "dirección", "person_name": "nombre",
}
_RISKS = {
    "instruction_integrity": "integridad de instrucciones", "control_evasion": "evasión de controles",
    "data_integrity": "integridad de datos", "sensitive_disclosure": "exposición de información",
}
_LEVELS = {"info": "informativa", "low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}


def redaction_caption(raw: str | None) -> str:
    if not isinstance(raw, str):
        return ""
    try:
        result = RedactionSummary.model_validate_json(raw)
    except ValidationError:
        return ""
    parts = [f"{_CATEGORIES[key]} ({value})" for key, value in result.by_category.items()]
    return ". ".join(filter(None, [f"Sustituciones realizadas: {result.total}", ", ".join(parts)]))


def risk_caption(raw: str | None) -> str:
    if not isinstance(raw, str):
        return ""
    try:
        result = RiskClassification.model_validate_json(raw)
    except ValidationError:
        return ""
    if result.highest_severity is None:
        return "Último análisis sin hallazgos de AI Safety."
    parts = [f"{_RISKS[key]} ({value})" for key, value in result.by_risk.items()]
    return f"Severidad máxima del último análisis: {_LEVELS[result.highest_severity]}. " + ", ".join(parts)
