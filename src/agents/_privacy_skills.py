"""Entrega recuentos y señales. Solo el piloto neuronal recibe texto saneado."""

from src.core import SkillContext, SkillRequest
from src.skills.aegis.redaction_summary import RedactionCounts, SummarizeRedactions
from src.skills.ai_safety.risk_classification import ClassifyRisks, RiskSignals
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText
from src.state.security_state import Finding

from ._common import AgentRuntime


def review_ai_text(runtime, text, updated):
    artifacts = updated["artifacts"]
    artifacts.pop("ai_safety_risk_dl", None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if ClassifyDL.ID not in executor.allowed("ai_safety", profile):
        return
    context = SkillContext(agent_id="ai_safety", profile=profile, skill_id=ClassifyDL.ID)
    payload = SafetyText(sanitized=text[:4096], truncated=len(text) > 4096)
    request = SkillRequest[SafetyText](context=context, payload=payload)
    result = executor.execute(request, agent_id="ai_safety", profile=profile).output
    artifacts["ai_safety_risk_dl"] = result.model_dump_json()
    if result.outcome == "fallback":
        updated["errors"].append("ai_safety.risk_dl no disponible. Se conservan las reglas.")


def summarize_redactions(
    runtime: AgentRuntime, counts: tuple[tuple[str, int], ...], artifacts: dict[str, str],
) -> None:
    artifacts.pop("aegis_redaction_summary", None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if SummarizeRedactions.ID not in executor.allowed("aegis", profile):
        return
    context = SkillContext(agent_id="aegis", profile=profile, skill_id=SummarizeRedactions.ID)
    request = SkillRequest[RedactionCounts](context=context, payload=RedactionCounts(counts=counts))
    result = executor.execute(request, agent_id="aegis", profile=profile)
    artifacts["aegis_redaction_summary"] = result.output.model_dump_json()


def classify_risks(runtime: AgentRuntime, findings: list[Finding], artifacts: dict[str, str]) -> None:
    artifacts.pop("ai_safety_risk_classification", None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if ClassifyRisks.ID not in executor.allowed("ai_safety", profile):
        return
    context = SkillContext(agent_id="ai_safety", profile=profile, skill_id=ClassifyRisks.ID)
    payload = RiskSignals(signals=tuple((item["id"], item["severity"]) for item in findings))
    request = SkillRequest[RiskSignals](context=context, payload=payload)
    result = executor.execute(request, agent_id="ai_safety", profile=profile)
    artifacts["ai_safety_risk_classification"] = result.output.model_dump_json()
