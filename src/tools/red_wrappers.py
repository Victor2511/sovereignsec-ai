"""Revisión defensiva de instantáneas HTTP e inventarios provistos por el operador."""

import re
from collections import defaultdict
from urllib.parse import urlsplit

from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import Finding
from src.tools._findings import FindingRule

_HEADER = re.compile(r"^([a-z][a-z0-9-]*):[ \t]*(.*)$", re.IGNORECASE)
_INVENTORY = re.compile(r"^(?:GET|HEAD)\s+(/[^\s?#]*)\s+(2\d{2})$", re.IGNORECASE)
_ADMIN_PATH = re.compile(r"(?:^|/)(?:admin|actuator|metrics|debug|swagger(?:-ui)?|openapi\.json)(?:/|$)", re.IGNORECASE)
_CORS = FindingRule(
    "surface-cors", "medium", "Política CORS amplia",
    "La evidencia incluye un origen comodín o nulo en la política CORS.",
    "Enumerar los orígenes permitidos y revisar el uso de credenciales en solicitudes entre orígenes.",
    ("OWASP Top 10", "NIST CSF 2.0"),
)
_HEADERS = FindingRule(
    "surface-headers", "low", "Cabeceras de protección ausentes",
    "Faltan cabeceras relevantes para el tipo de respuesta capturada.",
    "Configurar las cabeceras apropiadas en la aplicación o el proxy y revisar compatibilidad.",
    ("OWASP Top 10",),
)
_ENDPOINT = FindingRule(
    "surface-endpoint", "medium", "Superficies administrativas observadas",
    "El inventario incluye rutas administrativas o de diagnóstico con respuesta exitosa.",
    "Confirmar autenticación, autorización y restricciones de red sobre las rutas observadas.",
    ("OWASP Top 10", "NIST CSF 2.0"),
)


def review_http_snapshot(snapshot: str, *, target_scope: str, aegisdoc: AegisDoc | None = None) -> list[Finding]:
    """Revisa cabeceras y entradas GET/HEAD de un inventario capturado previamente."""
    doc = aegisdoc if aegisdoc is not None else AegisDoc()
    headers: dict[str, set[str]] = defaultdict(set)
    observed_endpoints = 0
    for line in snapshot.splitlines():
        if match := _INVENTORY.fullmatch(line.strip()):
            observed_endpoints += bool(_ADMIN_PATH.search(match[1]))
        elif match := _HEADER.fullmatch(line.strip()):
            headers[match[1].lower()].add(match[2].strip().lower())

    observations: list[tuple[FindingRule, str]] = []
    if headers.get("access-control-allow-origin", set()) & {"*", "null"}:
        observations.append((_CORS, "Cabecera Access-Control-Allow-Origin permisiva en la muestra."))
    missing = []
    if headers:
        try:
            https = urlsplit(target_scope).scheme == "https"
        except ValueError:
            https = False
        if https and not any(headers.get("strict-transport-security", ())):
            missing.append("Strict-Transport-Security")
        html = any(value.startswith("text/html") for value in headers.get("content-type", ()))
        if html and not any(headers.get("content-security-policy", ())):
            missing.append("Content-Security-Policy")
        if html and "nosniff" not in headers.get("x-content-type-options", ()):
            missing.append("X-Content-Type-Options")
    if missing:
        observations.append((_HEADERS, ", ".join(missing)))
    if observed_endpoints:
        observations.append((_ENDPOINT, f"Rutas administrativas o de diagnóstico observadas: {observed_endpoints}."))
    return [
        rule.finding(agent="red_team", category="red_team", evidence=evidence, aegisdoc=doc)
        for rule, evidence in observations
    ]
