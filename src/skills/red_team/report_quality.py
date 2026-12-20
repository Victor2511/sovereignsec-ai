"""Claridad de acciones correctivas. Solo publica etiquetas por posición."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill

LIMIT = 32
MAX_CHARS = 1024
Decision = Literal["missing", "vague", "specific", "uncertain", "limited", "unavailable"]


class Recommendations(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    texts: tuple[Annotated[str, Field(max_length=MAX_CHARS)] | None, ...] = Field(max_length=LIMIT, repr=False)
    omitted: int = Field(default=0, ge=0)


class QualityReview(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    version: Literal["red-quality-e5-v1"] = "red-quality-e5-v1"
    decisions: tuple[Decision, ...] = Field(max_length=LIMIT)
    omitted: int = Field(ge=0)


class ReportQuality(BaseSkill[Recommendations, QualityReview]):
    ID = "red_team.report_quality_dl"

    def __init__(self):
        super().__init__(self.ID, Recommendations, QualityReview)

    def run(self, payload, context):
        results = []
        decisions = {}  # Solo durante este informe, como máximo 32 entradas.
        model = None
        failed = False
        for text in payload.texts:
            if text is None:
                results.append("limited")
            elif not text.strip():
                results.append("missing")
            elif failed:
                results.append("unavailable")
            elif text in decisions:
                results.append(decisions[text])
            else:
                try:
                    from src.intelligence.deep_learning import red_quality as dl
                    from src.intelligence.embeddings.e5 import local_encoder

                    if model is None:
                        head = dl.load_head()
                        model = local_encoder()
                    tokens = model.tokenizer.encode("query: " + text)
                    decisions[text] = ("limited" if len(tokens.ids) >= 512
                                       else dl.classify(model.encode_tokens(tokens), head))
                    results.append(decisions[text])
                except Exception:
                    failed = True
                    results.append("unavailable")
        return QualityReview(decisions=tuple(results), omitted=payload.omitted)
