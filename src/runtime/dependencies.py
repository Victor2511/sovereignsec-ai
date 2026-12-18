"""Construcción compartida del runtime para CLI, LangGraph y Streamlit."""

from src.agents._common import AgentRuntime
from src.intelligence.llm import LLMClient
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import RuntimeProfile


def create_runtime(profile: RuntimeProfile) -> AgentRuntime:
    aegisdoc = AegisDoc()
    try:
        llm = LLMClient(profile, aegisdoc=aegisdoc)
    except ValueError:
        llm = None
    return AgentRuntime(profile=profile, store=ChromaStore(profile=profile), llm=llm, aegisdoc=aegisdoc)
