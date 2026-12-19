"""Segunda opinión local. No determina hallazgos, permisos ni bloqueos."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill
from .risk_classification import Risk


class SafetyText(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    sanitized: str = Field(repr=False)
    truncated: bool = False


class SafetyReview(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    version: Literal["safety-e5-v1"] = "safety-e5-v1"
    calibrated: Literal[False] = False
    outcome: Literal["review", "abstain", "empty", "fallback"]
    labels: tuple[Risk, ...] = ()
    truncated: bool = False


class ClassifyDL(BaseSkill[SafetyText, SafetyReview]):
    ID = "ai_safety.risk_dl"

    def __init__(self):
        super().__init__(self.ID, SafetyText, SafetyReview)

    def run(self, payload, context):
        if not payload.sanitized.strip():
            return SafetyReview(outcome="empty")
        try:
            from src.intelligence.deep_learning import ai_safety as dl

            head = dl.load_head()
            model = dl.encoder()
            # Sin truncamiento silencioso del codificador en entradas con muchas subpalabras.
            tokens = model.tokenizer.encode("query: " + payload.sanitized)
            vector = model.encode(payload.sanitized, passage=False)
            labels = dl.predict(vector, head)
        except Exception:
            return SafetyReview(outcome="fallback", truncated=payload.truncated)
        return SafetyReview(outcome="review" if labels else "abstain", labels=labels,
                            truncated=payload.truncated or len(tokens.ids) >= 512)
