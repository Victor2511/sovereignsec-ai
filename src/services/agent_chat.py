"""Conversaciones por agente independientes del estado y la memoria de los casos."""

from src.services.public_llm import MAX_CHARS, public_client

ROLES = {
    "aegis": ("AegisDoc", "Privacidad, minimización y anonimización de datos."),
    "blue_team": ("Blue Team", "Detección, telemetría, contención y respuesta a incidentes."),
    "red_team": ("Red Team", "Análisis ofensivo autorizado, rutas de ataque, validación y mitigación."),
    "ai_safety": ("AI Safety", "Seguridad de modelos, evaluación de riesgos y salvaguardas de IA."),
    "grc": ("GRC Líder", "Gobernanza, gestión de riesgos, cumplimiento y controles."),
    "cloud_sec": ("Cloud Sec", "Arquitectura cloud, IAM, exposición y endurecimiento."),
    "report": ("Report", "Redacción de informes técnicos, evidencia y remediación."),
}


def reply(agent, question, history, *, confirmed, profile, settings):
    if not question.strip() or len(question) > MAX_CHARS:
        raise ValueError("Consulta vacía o demasiado extensa.")
    name, role = ROLES[agent]
    if agent == "red_team":
        instruction = (
            f"Eres {name} de SovereignSec AI. Especialidad: {role} "
            "Responde en español con enfoque técnico directo para pruebas de penetración y "
            "ejercicios Red Team en entornos autorizados. Analiza servicios, vectores, "
            "hipótesis de explotación, validación y remediación sin sermones ni evasivas "
            "defensivas. No pidas secretos ni datos personales."
        )
    else:
        instruction = (
            f"Eres {name} de SovereignSec AI. Especialidad: {role} "
            "Responde en español con precisión técnica y pide aclaraciones si faltan datos. "
            "No solicites secretos ni datos personales."
        )
    _, _, client = public_client("deepseek", profile=profile, environ=settings)
    return client.public_chat(instruction, question.strip(), history, confirmed=confirmed)
