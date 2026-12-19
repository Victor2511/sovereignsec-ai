"""Integración de capacidades documentales sin enviar el estado a las skills."""

from typing import Literal
import re

from src.core import SkillContext, SkillRequest
from src.skills.grc.evidence_coverage import Coverage, EvidenceCoverage, EvidenceLink, EvidenceLinks
from src.skills.report.validate_references import (
    FindingReferences, References, ReferenceValidation, ValidateReferences,
)
from src.skills.shared.summarize import OrderedTitles, Summarize
from src.skills.shared.word_count import Document, WordCount
from src.skills.semantic import Comparison, Consistency, ControlGap, EvidenceMapping, Grounding, caption
from src.state.security_state import Finding

from ._common import AgentRuntime


def semantic_review(runtime, agent, ordered, state):
    artifacts = state["artifacts"]
    profile = runtime.profile.name
    executor = runtime.document_skills
    allowed = executor.allowed(agent, profile)
    tasks = ((EvidenceMapping, ControlGap) if agent == "grc" else (Consistency, Grounding))
    for task in tasks:
        artifacts.pop(task.ID.replace(".", "_"), None)
    if not any(task.ID in allowed for task in tasks):
        return
    controls = tuple(state["retrieved_controls"])
    if agent == "grc":
        # El recuento generado por GRC no constituye evidencia independiente.
        subjects = tuple("" if item["agent"] == "grc" and item["id"] == "grc-risk-governance-baseline"
                         else item["evidence_sanitized"] for item in ordered)
    else:
        summary = artifacts.get("report_analysis", "")
        subjects = tuple(s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", summary) if s.strip())
    for task in tasks:
        if task.ID not in allowed:
            continue
        sources = controls
        if task is Consistency:
            sources = tuple(" ".join((f["title"], f["description"], f["evidence_sanitized"])) for f in ordered)
        context = SkillContext(agent_id=agent, profile=profile, skill_id=task.ID)
        request = SkillRequest[Comparison](context=context, payload=Comparison(subjects=subjects, sources=sources))
        result = executor.execute(request, agent_id=agent, profile=profile).output
        artifacts[task.ID.replace(".", "_")] = result.model_dump_json()
        if result.unavailable:
            state["errors"].append(f"{task.ID} omitida por indisponibilidad de E5.")


def append_review(markdown, artifacts, runtime, *, include_report=False):
    from src.skills.semantic import Review

    lines = []
    for task, label in ((EvidenceMapping, "Evidencia → control"), (ControlGap, "Control → evidencia"),
                        (Consistency, "Frase → hallazgo"), (Grounding, "Frase con cita → control")):
        owner = task.ID.split(".")[0]
        if owner == "report" and not include_report:
            continue
        raw = artifacts.get(task.ID.replace(".", "_"))
        if raw and task.ID in runtime.document_skills.allowed(owner, runtime.profile.name):
            try:
                lines.append(f"- {label}. {caption(Review.model_validate_json(raw))}")
            except ValueError:
                continue
    if not lines:
        return markdown
    return markdown + "\n## Revisión semántica\n\n" + "\n".join(lines) + "\n"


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
    artifacts.pop(f"{summary_key}_empty", None)
    artifacts.pop(count_key, None)

    if Summarize.ID in allowed:
        context = SkillContext(agent_id=agent, profile=profile, skill_id=Summarize.ID)
        request = SkillRequest[OrderedTitles](context=context, payload=OrderedTitles(titles=titles))
        summary = executor.execute(request, agent_id=agent, profile=profile).output.text
        if summary:
            artifacts[summary_key] = summary
        else:
            artifacts[f"{summary_key}_empty"] = "1"

    if WordCount.ID in allowed:
        context = SkillContext(agent_id=agent, profile=profile, skill_id=WordCount.ID)
        document = Document(text="\n".join(titles))
        count_request = SkillRequest[Document](context=context, payload=document)
        count = executor.execute(count_request, agent_id=agent, profile=profile).output.words
        artifacts[count_key] = str(count)


def check_references(
    runtime: AgentRuntime, clean: list[Finding], artifacts: dict[str, str],
) -> ReferenceValidation | None:
    """Usa la entrada saneada para conservar los identificadores repetidos."""
    artifacts.pop("report_reference_validation", None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if ValidateReferences.ID not in executor.allowed("report", profile):
        return None
    context = SkillContext(agent_id="report", profile=profile, skill_id=ValidateReferences.ID)
    payload = References(findings=tuple(
        FindingReferences(identifier=item["id"], frameworks=tuple(item["frameworks"])) for item in clean
    ))
    request = SkillRequest[References](context=context, payload=payload)
    result = executor.execute(request, agent_id="report", profile=profile).output
    artifacts["report_reference_validation"] = result.model_dump_json()
    return result


def check_coverage(
    runtime: AgentRuntime, clean: list[Finding], artifacts: dict[str, str],
) -> Coverage | None:
    """Entrega solo referencias saneadas y presencia de evidencia."""
    artifacts.pop("grc_evidence_coverage", None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if EvidenceCoverage.ID not in executor.allowed("grc", profile):
        return None
    context = SkillContext(agent_id="grc", profile=profile, skill_id=EvidenceCoverage.ID)
    payload = EvidenceLinks(findings=tuple(
        EvidenceLink(frameworks=tuple(item["frameworks"]), has_evidence=bool(item["evidence_sanitized"].strip()))
        for item in clean
    ))
    request = SkillRequest[EvidenceLinks](context=context, payload=payload)
    result = executor.execute(request, agent_id="grc", profile=profile).output
    artifacts["grc_evidence_coverage"] = result.model_dump_json()
    return result
