"""Construcción compartida del runtime para CLI, LangGraph y Streamlit."""

from src.agents._common import AgentRuntime
from src.intelligence.llm import LLMClient
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.intelligence.llm.routing import mode_for
from src.runtime.profile_manager import RuntimeProfile, load_environment


def create_runtime(profile: RuntimeProfile) -> AgentRuntime:
    aegisdoc = AegisDoc()
    try:
        settings = load_environment()
        if mode_for(settings) == "cloud":
            llm = None
        elif settings.get("LLM_PROVIDER") == "deepseek":
            llm = LLMClient(profile, aegisdoc=aegisdoc, environ={**settings, "LLM_PROVIDER": "ollama"})
        else:
            llm = LLMClient(profile, aegisdoc=aegisdoc)
    except ValueError:
        llm = None
    return AgentRuntime(profile=profile, store=ChromaStore(profile=profile), llm=llm, aegisdoc=aegisdoc)
