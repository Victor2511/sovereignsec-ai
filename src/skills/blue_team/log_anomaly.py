"""El ejecutor solo recibe estadísticas de ventanas completas."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill

Number = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Window = tuple[Number, Number, Number, Number, Number, Number]


class Windows(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    values: tuple[Window, ...] = Field(max_length=50, repr=False)
    remainder: int = Field(ge=0, lt=20)
    ignored: int = Field(ge=0, le=1000)
    truncated: bool


class Anomalies(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    version: Literal["blue-ae-v1"] = "blue-ae-v1"
    scores: tuple[Number, ...] = Field(max_length=50)
    threshold: Number | None
    remainder: int = Field(ge=0, lt=20)
    ignored: int = Field(ge=0, le=1000)
    truncated: bool
    unavailable: bool

    @property
    def total(self):
        return len(self.scores)

    @property
    def flagged(self):
        return tuple(i for i, s in enumerate(self.scores, 1) if self.threshold is not None and s > self.threshold)


class LogAnomaly(BaseSkill[Windows, Anomalies]):
    ID = "blue_team.log_anomaly_score"

    def __init__(self):
        super().__init__(self.ID, Windows, Anomalies)

    def run(self, payload, context):
        scores, threshold, unavailable = (), None, False
        if payload.values:
            try:
                from src.intelligence.deep_learning.blue_anomaly import score, weights

                model = weights()
                # Agrupar solo ventanas idénticas de esta llamada sin cambiar posiciones.
                errors = {row: score(row, model) for row in dict.fromkeys(payload.values)}
                scores = tuple(errors[row] for row in payload.values)
                threshold = model["threshold"]
            except (ImportError, OSError, ValueError, ArithmeticError, KeyError, TypeError):
                scores, threshold, unavailable = (), None, True
        return Anomalies(scores=scores, threshold=threshold, unavailable=unavailable,
                         remainder=payload.remainder, ignored=payload.ignored, truncated=payload.truncated)
