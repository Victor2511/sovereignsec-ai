"""Validación de destinos y construcción de solicitudes para los proveedores del MVP."""

import logging
from collections.abc import Mapping
from ipaddress import ip_address

import httpx

from src.privacy.aegisdoc import RedactionResult
from src.runtime.profile_manager import RuntimeProfile

# Conservar los filtros y manejadores de auditoría existentes.
AUDIT_LOG = logging.getLogger("src.runtime.llm_client")


class ExternalInferenceBlocked(PermissionError):
    """La configuración o la clasificación impide enviar la solicitud."""


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _endpoint(base: str, suffix: str, *, local: bool) -> httpx.URL:
    try:
        url = httpx.URL(base)
    except httpx.InvalidURL:
        raise ValueError("URL de inferencia inválida.") from None
    if not url.host or url.userinfo or b"?" in url.raw_path or "#" in base:
        raise ValueError("URL de inferencia inválida.")
    if local and (url.scheme not in ("http", "https") or not _is_loopback(url.host)):
        raise ValueError("OLLAMA_BASE_URL debe apuntar a una interfaz loopback por HTTP o HTTPS.")
    if not local and url.scheme != "https":
        raise ValueError("EXTERNAL_API_BASE_URL debe usar HTTPS.")
    return url.copy_with(path=f"{url.path.rstrip('/')}/{suffix}")


def prepare_request(
    context: RedactionResult,
    *,
    settings: Mapping[str, str],
    profile: RuntimeProfile,
    local: bool,
) -> tuple[httpx.URL, dict[str, str], dict]:
    """Aplica la política de salida antes de abrir el transporte HTTP."""
    headers: dict[str, str] = {}
    if local:
        url = _endpoint(
            settings.get("OLLAMA_BASE_URL", "http://localhost:11434"), "api/generate", local=True
        )
        ctx_tokens = min(profile.max_context_tokens, 8192)
        payload = {
            "model": profile.default_ollama_model,
            "prompt": context.sanitized_context,
            "stream": False,
            "options": {"num_ctx": ctx_tokens},
        }
        if profile.name == "lite":
            payload["keep_alive"] = 0
    else:
        if settings.get("ALLOW_EXTERNAL_API", "false").strip().lower() != "true":
            AUDIT_LOG.warning("Inferencia externa bloqueada por configuración.")
            raise ExternalInferenceBlocked("La API externa está deshabilitada.")
        if context.contains_sensitive_data:
            AUDIT_LOG.warning("Inferencia externa bloqueada por clasificación %s.", context.sensitivity)
            raise ExternalInferenceBlocked("Solo se admite contexto de origen público en la API externa.")
        api_key = settings.get("EXTERNAL_API_KEY", "").strip()
        base_url = settings.get("EXTERNAL_API_BASE_URL", "").strip()
        model = settings.get("EXTERNAL_API_MODEL", "").strip()
        if not all((api_key, base_url, model)):
            raise ValueError("La API externa requiere EXTERNAL_API_KEY, EXTERNAL_API_BASE_URL y EXTERNAL_API_MODEL.")
        url = _endpoint(base_url, "chat/completions", local=False)
        headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": context.sanitized_context}],
            "stream": False,
        }
        AUDIT_LOG.info("Solicitud de inferencia externa autorizada con clasificación pública.")

    return url, headers, payload
