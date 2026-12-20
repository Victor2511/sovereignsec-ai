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


DEEPSEEK_BASE = "https://api.deepseek.com"
DEEPSEEK_DEFAULT = "deepseek-flash"


def ollama_endpoint(settings: Mapping[str, str]) -> httpx.URL:
    return _endpoint(settings.get("OLLAMA_BASE_URL", "http://localhost:11434"), "api/generate", local=True)


def deepseek_config(settings: Mapping[str, str]) -> tuple[str, str]:
    """Las credenciales específicas solo se usan en el servicio oficial."""
    base = settings.get("EXTERNAL_API_BASE_URL", "").strip().rstrip("/")
    if base not in ("", DEEPSEEK_BASE, DEEPSEEK_BASE + "/v1"):
        raise ValueError("DeepSeek requiere el destino oficial https://api.deepseek.com.")
    key = settings.get("DEEPSEEK_API_KEY", "").strip()
    if not key and base and settings.get("EXTERNAL_API_PROVIDER", "deepseek") == "deepseek":
        key = settings.get("EXTERNAL_API_KEY", "").strip()
    if not key or not key.isascii() or not key.isprintable() or " " in key:
        raise ValueError("Configura DEEPSEEK_API_KEY en .env.")
    model = settings.get("DEEPSEEK_MODEL", "").strip() or settings.get("EXTERNAL_API_MODEL", "").strip()
    if model in ("", "deepseek-chat", "deepseek-v4-flash"):
        model = DEEPSEEK_DEFAULT
    if model not in (DEEPSEEK_DEFAULT, "deepseek-v4-pro"):
        raise ValueError("Elige deepseek-flash o deepseek-v4-pro en DEEPSEEK_MODEL.")
    return key, model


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
        url = ollama_endpoint(settings)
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
        allow_lab_ips = settings.get("RED_TEAM_ALLOW_PRIVATE_IPS", "false").strip().lower() == "true"
        ip_only_redaction = allow_lab_ips and all(
            kind in ("ipv4_private", "ipv6_internal") for kind, _ in context.redaction_counts
        )
        if context.contains_sensitive_data and not ip_only_redaction:
            AUDIT_LOG.warning("Inferencia externa bloqueada por clasificación %s.", context.sensitivity)
            raise ExternalInferenceBlocked("Solo se admite contexto de origen público en la API externa.")
        api_key = settings.get("EXTERNAL_API_KEY", "").strip()
        base_url = settings.get("EXTERNAL_API_BASE_URL", "").strip()
        model = settings.get("EXTERNAL_API_MODEL", "").strip()
        deepseek = settings.get("LLM_PROVIDER") == "deepseek" and (
            settings.get("DEEPSEEK_API_KEY", "").strip()
            or base_url.rstrip("/") in ("", DEEPSEEK_BASE, DEEPSEEK_BASE + "/v1")
        )
        if deepseek:
            api_key, model = deepseek_config(settings)
            base_url = DEEPSEEK_BASE
        if not all((api_key, base_url, model)):
            raise ValueError("La API externa requiere EXTERNAL_API_KEY, EXTERNAL_API_BASE_URL y EXTERNAL_API_MODEL.")
        url = _endpoint(base_url, "chat/completions", local=False)
        headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": context.sanitized_context}],
            "stream": False,
        }
        if deepseek:
            payload.update(max_tokens=2048, thinking={"type": "disabled"})
        AUDIT_LOG.info("Solicitud de inferencia externa autorizada con clasificación pública.")

    return url, headers, payload
