"""Identidades de confianza compartidas por configuración, ejecución y auditoría."""

from typing import Literal, get_args

from src.core import SkillContractError

from .aegis.redaction_summary import SummarizeRedactions
from .ai_safety.risk_classification import ClassifyRisks
from .ai_safety.risk_dl import ClassifyDL
from .blue_team.evidence_timeline import EvidenceTimeline
from .blue_team.log_anomaly import LogAnomaly
from .cloud_sec.control_mapping import ControlMapping
from .grc.evidence_coverage import EvidenceCoverage
from .red_team.report_quality import ReportQuality
from .red_team.report_validation import ReportValidation
from .registry import SkillRegistry
from .report.validate_references import ValidateReferences
from .semantic import SEMANTIC
from .shared.summarize import Summarize
from .shared.word_count import WordCount

AgentId = Literal["aegis", "ai_safety", "blue_team", "cloud_sec", "grc", "red_team", "report"]
AGENTS = get_args(AgentId)

# Solo se registran clases locales. El YAML nunca elige qué código importar.
IMPLEMENTATIONS = (
    WordCount, Summarize, EvidenceCoverage, ValidateReferences, SummarizeRedactions, ClassifyRisks,
    EvidenceTimeline, ControlMapping, ReportValidation, *SEMANTIC, ClassifyDL, LogAnomaly, ReportQuality,
)


def known_skill(name: str) -> bool:
    return any(name == implementation.ID for implementation in IMPLEMENTATIONS)


def build_registry() -> SkillRegistry:
    instances = []
    for implementation in IMPLEMENTATIONS:
        skill = implementation()
        if skill.skill_id != implementation.ID:
            raise SkillContractError("La identidad declarada no coincide con la implementación.")
        instances.append(skill)
    return SkillRegistry(instances)
