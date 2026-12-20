"""Consulta aislada de material público, sin memoria, historial ni adjuntos."""

from src.intelligence.llm import ExternalInferenceBlocked, LLMClient
from src.intelligence.llm.provider import deepseek_config, ollama_endpoint
from src.runtime.profile_manager import load_environment, load_profile

PROVIDERS = ("ollama", "deepseek")
MAX_CHARS = 6000


def public_client(provider, *, profile=None, environ=None, transport=None):
    settings = load_environment() if environ is None else dict(environ)
    selected = provider or settings.get("LLM_PROVIDER", "ollama")
    if selected not in PROVIDERS:
        raise ValueError("Selecciona ollama o deepseek para la consulta pública.")
    allow_private_ips = settings.get("RED_TEAM_ALLOW_PRIVATE_IPS", "false").strip().lower()
    settings["LLM_PROVIDER"] = selected
    config = load_profile(profile, environ=settings)
    model = config.default_ollama_model
    if selected == "deepseek":
        if settings.get("ALLOW_EXTERNAL_API", "").strip().lower() != "true":
            raise ExternalInferenceBlocked("DeepSeek está desactivado. Revisa ALLOW_EXTERNAL_API en .env.")
        key, model = deepseek_config(settings)
        settings = {
            "LLM_PROVIDER": "deepseek",
            "ALLOW_EXTERNAL_API": "true",
            "DEEPSEEK_API_KEY": key,
            "DEEPSEEK_MODEL": model,
            "RED_TEAM_ALLOW_PRIVATE_IPS": "true" if allow_private_ips == "true" else "false",
        }
    else:
        ollama_endpoint(settings)
    return selected, model, LLMClient(config, environ=settings, transport=transport)


def ask_public(provider, question, *, confirmed=False, profile=None, environ=None, transport=None):
    if not question.strip() or len(question) > MAX_CHARS:
        raise ValueError(f"Escribe entre 1 y {MAX_CHARS} caracteres.")
    selected, _, client = public_client(provider, profile=profile, environ=environ, transport=transport)
    if selected == "deepseek" and not confirmed:
        raise ExternalInferenceBlocked("Confirma el origen público y autoriza el envío a DeepSeek.")
    return client.generate(question.strip(), sensitivity="public")
