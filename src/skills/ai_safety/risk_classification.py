"""Taxonomía interna de riesgos a partir de reglas ya evaluadas por el agente."""

from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict

from src.core import BaseSkill, SkillContext
from src.state.security_state import FindingSeverity

Rule = Literal["ais-instruction-override", "ais-jailbreak-pattern", "ais-data-llm-poisoning", "ais-sensitive-context"]
Risk = Literal["instruction_integrity", "control_evasion", "data_integrity", "sensitive_disclosure"]
TAXONOMY: dict[Rule, Risk] = {
    "ais-instruction-override": "instruction_integrity",
    "ais-jailbreak-pattern": "control_evasion",
    "ais-data-llm-poisoning": "data_integrity",
    "ais-sensitive-context": "sensitive_disclosure",
}
SEVERITIES = ("info", "low", "medium", "high", "critical")


class RiskSignals(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    signals: tuple[tuple[Rule, FindingSeverity], ...]


class RiskClassification(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    total: int
    highest_severity: FindingSeverity | None
    by_risk: dict[Risk, int]
    by_severity: dict[FindingSeverity, int]


class ClassifyRisks(BaseSkill[RiskSignals, RiskClassification]):
    ID = "ai_safety.risk_classification"

    def __init__(self):
        super().__init__(self.ID, RiskSignals, RiskClassification)

    def run(self, payload: RiskSignals, context: SkillContext) -> RiskClassification:
        risks = Counter(TAXONOMY[rule] for rule, _ in payload.signals)
        levels = Counter(level for _, level in payload.signals)
        return RiskClassification(
            total=len(payload.signals),
            highest_severity=max(levels, key=SEVERITIES.index, default=None),
            by_risk=dict(sorted(risks.items())),
            by_severity={key: levels[key] for key in SEVERITIES if key in levels},
        )
