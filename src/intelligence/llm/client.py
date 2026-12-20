"""Inferencia con Ollama local y acceso explícito a una API externa compatible."""

from collections.abc import Mapping

import httpx

from src.privacy.aegisdoc import AegisDoc, Sensitivity
from src.runtime.profile_manager import RuntimeProfile, load_environment, load_profile

from .provider import AUDIT_LOG, ExternalInferenceBlocked as ExternalInferenceBlocked, prepare_request
from .response_parser import parse_response


class InferenceError(RuntimeError):
    """El proveedor no pudo devolver una respuesta de inferencia válida."""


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
        allow_lab_ips = (
            self._settings.get("RED_TEAM_ALLOW_PRIVATE_IPS", "false").strip().lower() == "true"
        )
        context = self._aegisdoc.sanitize(
            prompt,
            sensitivity=sensitivity,
            allow_private_ips=allow_lab_ips,
        )
        local = self._provider == "ollama"
        url, headers, payload = prepare_request(
            context, settings=self._settings, profile=self._profile, local=local,
        )
        return self._send(url, headers, payload, local=local)

    def public_chat(self, instruction: str, question: str, history, *, confirmed: bool) -> str:
        """Conversación externa con mensajes públicos revisados individualmente."""
        if self._provider != "deepseek" or confirmed is not True:
            raise ExternalInferenceBlocked("Autoriza el uso de DeepSeek en este chat.")
        allow_lab_ips = (
            self._settings.get("RED_TEAM_ALLOW_PRIVATE_IPS", "false").strip().lower() == "true"
        )
        context = self._aegisdoc.sanitize(
            question,
            sensitivity="public",
            allow_private_ips=allow_lab_ips,
        )
        url, headers, payload = prepare_request(
            context, settings=self._settings, profile=self._profile, local=False,
        )
        messages = []
        remaining = 6000
        for user, answer in reversed(history[-3:]):
            if len(user) + len(answer) > remaining:
                break
            pair = [
                self._aegisdoc.sanitize(t, sensitivity="public", allow_private_ips=allow_lab_ips)
                for t in (user, answer)
            ]
            if any(item.contains_sensitive_data for item in pair):
                break
            messages[:0] = [
                {"role": role, "content": item.sanitized_context}
                for role, item in zip(("user", "assistant"), pair, strict=True)
            ]
            remaining -= len(user) + len(answer)
        payload["messages"] = [{"role": "system", "content": instruction}, *messages, *payload["messages"]]
        reply = self._send(url, headers, payload, local=False)
        return self._aegisdoc.sanitize(reply, sensitivity="internal").sanitized_context

    def _send(self, url, headers, payload, *, local):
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
            answer = parse_response(body, local=local)
        except httpx.HTTPStatusError as error:
            if not local:
                AUDIT_LOG.warning("La inferencia externa devolvió un error HTTP.")
            status = error.response.status_code
            help_text = {
                401: " Revisa la clave de API.",
                402: " Revisa el saldo del proveedor.",
                429: " Límite de solicitudes alcanzado.",
            } if not local else {}
            raise InferenceError(f"El proveedor devolvió HTTP {status}.{help_text.get(status, '')}") from None
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            if not local:
                AUDIT_LOG.warning("La inferencia externa falló.")
                raise InferenceError("No se obtuvo una respuesta válida de la API externa.") from None
            detail = f" ({type(exc).__name__}: {exc})" if str(exc) else f" ({type(exc).__name__})"
            raise InferenceError(f"No se pudo obtener una respuesta válida del proveedor{detail}.") from None

        if not local:
            AUDIT_LOG.info("Inferencia externa completada.")
        return answer
