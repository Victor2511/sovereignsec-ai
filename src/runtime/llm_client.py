"""Inferencia con Ollama local y acceso explícito a una API externa compatible."""

import logging
from collections.abc import Mapping
from ipaddress import ip_address

import httpx

from src.privacy.aegisdoc import AegisDoc, Sensitivity
from src.runtime.profile_manager import RuntimeProfile, load_environment, load_profile

_AUDIT_LOG = logging.getLogger(__name__)


class ExternalInferenceBlocked(PermissionError):
    """La configuración o la clasificación impide enviar la solicitud."""


class InferenceError(RuntimeError):
    """El proveedor no pudo devolver una respuesta de inferencia válida."""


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


class LLMClient:
    def __init__(
        self,
        profile: RuntimeProfile | None = None,
        *,
        environ: Mapping[str, str] | None = None,
        aegisdoc: AegisDoc | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 180.0,
    ) -> None:
        self._settings = load_environment() if environ is None else dict(environ)
        self._profile = profile if profile is not None else load_profile(environ=self._settings)
        self._aegisdoc = aegisdoc if aegisdoc is not None else AegisDoc()
        self._transport = transport
        self._timeout = timeout
        self._provider = self._settings.get("LLM_PROVIDER", "ollama")
        external_provider = self._settings.get("EXTERNAL_API_PROVIDER", "deepseek")
        if not self._provider or self._provider not in ("ollama", external_provider):
            raise ValueError("LLM_PROVIDER debe ser ollama o coincidir con EXTERNAL_API_PROVIDER.")

    def generate(self, prompt: str, *, sensitivity: Sensitivity = "internal") -> str:
        """Clasifica el prompt original y envía únicamente el contexto saneado."""
        if not prompt.strip():
            raise ValueError("El prompt está vacío.")
        context = self._aegisdoc.sanitize(prompt, sensitivity=sensitivity)
        settings = self._settings
        local = self._provider == "ollama"
        headers: dict[str, str] = {}
        if local:
            url = _endpoint(
                settings.get("OLLAMA_BASE_URL", "http://localhost:11434"), "api/generate", local=True
            )
            ctx_tokens = min(self._profile.max_context_tokens, 8192)
            payload = {
                "model": self._profile.default_ollama_model,
                "prompt": context.sanitized_context,
                "stream": False,
                "options": {"num_ctx": ctx_tokens},
            }
            if self._profile.name == "lite":
                payload["keep_alive"] = 0
        else:
            if settings.get("ALLOW_EXTERNAL_API", "false").strip().lower() != "true":
                _AUDIT_LOG.warning("Inferencia externa bloqueada por configuración.")
                raise ExternalInferenceBlocked("La API externa está deshabilitada.")
            if context.contains_sensitive_data:
                _AUDIT_LOG.warning("Inferencia externa bloqueada por clasificación %s.", context.sensitivity)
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
            _AUDIT_LOG.info("Solicitud de inferencia externa autorizada con clasificación pública.")

        try:
            with httpx.Client(
                transport=self._transport,
                timeout=self._timeout,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                response = client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                body = response.json()
            answer = body["response"] if local else body["choices"][0]["message"]["content"]
            if not isinstance(answer, str) or not answer.strip():
                raise TypeError("El proveedor devolvió una respuesta vacía o no textual.")
        except httpx.HTTPStatusError as error:
            if not local:
                _AUDIT_LOG.warning("La inferencia externa devolvió un error HTTP.")
            raise InferenceError(f"El proveedor devolvió HTTP {error.response.status_code}.") from None
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            if not local:
                _AUDIT_LOG.warning("La inferencia externa falló.")
            detail = f" ({type(exc).__name__}: {exc})" if str(exc) else f" ({type(exc).__name__})"
            raise InferenceError(f"No se pudo obtener una respuesta válida del proveedor{detail}.") from None

        if not local:
            _AUDIT_LOG.info("Inferencia externa completada.")
        return answer