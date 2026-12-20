"""Construcción compartida del runtime para CLI, LangGraph y Streamlit."""

from src.agents._common import AgentRuntime
from src.intelligence.llm import LLMClient
from src.intelligence.llm.routing import mode_for
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import RuntimeProfile, load_environment


def create_runtime(profile: RuntimeProfile) -> AgentRuntime:
    aegisdoc = AegisDoc()
    try:
        settings = load_environment()
        current_mode = mode_for(settings)
        allow_external = settings.get("ALLOW_EXTERNAL_API", "false").strip().lower() == "true"
        has_deepseek_key = bool(settings.get("DEEPSEEK_API_KEY", "").strip())

        if current_mode == "local":
            llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "ollama"})
        elif current_mode == "cloud":
            if allow_external and has_deepseek_key:
                llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "deepseek"})
            else:
                llm = None
        elif current_mode == "hybrid":
            if allow_external and has_deepseek_key:
                llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "deepseek"})
            else:
                llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "ollama"})
        else:
            llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "ollama"})
    except ValueError:
        llm = None
    return AgentRuntime(profile=profile, store=ChromaStore(profile=profile), llm=llm, aegisdoc=aegisdoc)
