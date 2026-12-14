"""Orientación para revisar hallazgos declarados por un analista."""
from dataclasses import dataclass
import re
import unicodedata


@dataclass(frozen=True)
class Review:
    topic: str
    pattern: str
    priority: int
    action: str
    closure: str
    reference: str


REVIEWS = {
    "secrets": Review(
        "Gestión de secretos", r"\b(?:secretos?|secrets?|tokens?|api[ _-]?key|credenciales|contrasenas?|passwords?)\b", 85,
        "Identificar al propietario y delimitar la exposición. Si se confirma, revocar y rotar el secreto afectado.",
        "Conservar el registro de revocación y la revisión de uso posterior, sin copiar el secreto.",
        "Secrets_Management"),
    "mfa": Review(
        "Autenticación multifactor", r"\b(?:mfa|2fa|multifactor|doble factor)\b", 75,
        "Revisar la política de MFA, priorizar cuentas privilegiadas y documentar excepciones.",
        "Adjuntar la política efectiva y eventos de autenticación que acrediten el segundo factor.",
        "Multifactor_Authentication"),
    "access": Review(
        "Control de acceso", r"\b(?:permisos?|privilegios?|autorizacion|acl|permissions?|authorization|access control)\b", 70,
        "Comparar permisos efectivos con la matriz de roles y retirar concesiones innecesarias tras revisar su impacto.",
        "Contrastar la exportación de permisos posterior con la matriz aprobada por el propietario.",
        "Authorization"),
    "tls": Review(
        "Transporte seguro", r"\b(?:tls|ssl|certificados?|certificates?)\b", 55,
        "Revisar vigencia, nombres y cadena del certificado. Programar la renovación y las alertas de caducidad.",
        "Documentar la configuración aplicada y la vigencia del certificado servido según el monitor autorizado.",
        "Transport_Layer_Security"),
    "logging": Review(
        "Registro de eventos", r"\b(?:logs?|logging|registros? de eventos|trazabilidad|siem)\b", 45,
        "Comparar la política de registro del activo con los eventos recibidos en el colector.",
        "Adjuntar un evento de prueba autorizado con su origen, hora y recepción en el colector.",
        "Logging"),
    "review": Review(
        "Revisión manual", "", 30,
        "Identificar el control afectado y solicitar evidencia al responsable antes de modificar el activo.",
        "Documentar el criterio de aceptación y el resultado de la revisión independiente.", ""),
}


def classify(summary: str) -> str:
    text = unicodedata.normalize("NFKD", summary.casefold()).encode("ascii", "ignore").decode()
    return next(key for key, review in REVIEWS.items() if re.search(review.pattern, text))
