"""Integración de capacidades documentales sin enviar el estado a las skills."""

from typing import Literal

from src.core import SkillContext, SkillRequest
from src.skills.shared.summarize import OrderedTitles
from src.skills.shared.word_count import Document
from src.state.security_state import Finding

from ._common import AgentRuntime


def enrich_document(
    runtime: AgentRuntime,
    agent: Literal["grc", "report"],
    ordered: list[Finding],
    artifacts: dict[str, str],
) -> None:
    """Actualiza solo los resultados propios en la copia creada por runtime.complete."""
    executor = runtime.document_skills
    profile = runtime.profile.name
    allowed = executor.allowed(agent, profile)
    titles = tuple(item["title"] for item in ordered)
    summary_key = f"{agent}_summary"
    count_key = f"{agent}_title_word_count"
    artifacts.pop(summary_key, None)
    artifacts.pop(count_key, None)

    if "shared.summarize" in allowed:
        context = SkillContext(agent_id=agent, profile=profile, skill_id="shared.summarize")
        request = SkillRequest[OrderedTitles](context=context, payload=OrderedTitles(titles=titles))
        summary = executor.execute(request, agent_id=agent, profile=profile).output.text
        if summary:
            artifacts[summary_key] = summary

    if "shared.word_count" in allowed:
        context = SkillContext(agent_id=agent, profile=profile, skill_id="shared.word_count")
        document = Document(text="\n".join(titles))
        count_request = SkillRequest[Document](context=context, payload=document)
        count = executor.execute(count_request, agent_id=agent, profile=profile).output.words
        artifacts[count_key] = str(count)
