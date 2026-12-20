"""Estado operativo por llamada. No serializa entradas, etiquetas ni puntuaciones."""

from pydantic import BaseModel, ConfigDict

from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyReview
from src.skills.blue_team.log_anomaly import Anomalies, LogAnomaly
from src.skills.red_team.report_quality import QualityReview, ReportQuality

PILOTS = frozenset((ClassifyDL.ID, LogAnomaly.ID, ReportQuality.ID))


class ModelUse(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    inferred: bool
    fallback: bool
    limited: bool


def model_use(output) -> ModelUse | None:
    if isinstance(output, SafetyReview):
        return ModelUse(inferred=output.outcome in ("review", "abstain"),
                        fallback=output.outcome == "fallback", limited=output.truncated)
    if isinstance(output, Anomalies):
        return ModelUse(inferred=bool(output.scores), fallback=output.unavailable, limited=output.truncated)
    if isinstance(output, QualityReview):
        return ModelUse(inferred=any(d in ("vague", "specific", "uncertain") for d in output.decisions),
                        fallback="unavailable" in output.decisions,
                        limited=bool(output.omitted) or "limited" in output.decisions)
    return None
