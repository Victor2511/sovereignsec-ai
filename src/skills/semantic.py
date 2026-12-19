"""Revisión orientativa. Los resultados solo contienen posiciones y puntuaciones."""

from functools import lru_cache
from pathlib import Path
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill
from src.intelligence.embeddings.e5 import E5
from src.runtime.profile_manager import PROJECT_ROOT, load_environment

_CODE = re.compile(r"\b(?:A(?:\.\d+){2,}|(?:LLM|A)\d{2}(?::\d{4})?|[A-Z]{2}\.[A-Z]{2}-\d{2})\b", re.I)
_NEGATIVE = re.compile(r"\b(no|sin|nunca|ningún|not|never|without)\b", re.I)
MIN_SCORE = 0.84


class Contract(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class Comparison(Contract):
    subjects: tuple[str, ...] = Field(repr=False)
    sources: tuple[str, ...] = Field(repr=False)


class Decision(Contract):
    position: int = Field(gt=0)
    source: int | None = Field(default=None, gt=0)
    score: float | None = Field(default=None, ge=-1, le=1)
    reason: Literal["candidate", "weak", "missing", "polarity", "unknown_code", "no_claim"]


class Review(Contract):
    rows: tuple[Decision, ...]
    unavailable: bool = False

    @property
    def total(self):
        return len(self.rows)


@lru_cache(maxsize=1)
def _model(folder):
    return E5(folder)


class BackendUnavailable(Exception):
    pass


def compare(pairs):
    """El caché de vectores se descarta al terminar cada solicitud."""
    vectors = {}
    folder = load_environment().get("E5_MODEL_DIR") or "outputs/phase25/model"

    def vector(text, passage):
        key = (text, passage)
        if key not in vectors:
            try:
                vectors[key] = _model(PROJECT_ROOT / Path(folder).expanduser()).encode(text, passage=passage)
            except Exception:
                raise BackendUnavailable from None
        return vectors[key]

    rows = []
    for pos, subject, candidates, polarity in pairs:
        if not subject.strip() or not candidates:
            rows.append(Decision(position=pos, reason="missing"))
            continue
        query = vector(subject, False)
        scores = [(sum(a * b for a, b in zip(query, vector(text, True), strict=True)), i, text)
                  for i, text in candidates]
        score, index, match = max(scores, key=lambda item: item[0])
        reason = "weak" if score < MIN_SCORE else "candidate"
        if polarity and bool(_NEGATIVE.search(subject)) != bool(_NEGATIVE.search(match)):
            reason = "polarity"
        rows.append(Decision(position=pos, source=index, score=round(score, 5), reason=reason))
    return rows


class SemanticSkill(BaseSkill[Comparison, Review]):
    def __init__(self):
        super().__init__(self.ID, Comparison, Review)

    def run(self, payload, context):
        try:
            return Review(rows=tuple(self.review(payload)))
        except BackendUnavailable:
            # El backend opcional nunca debe publicar el texto del error.
            return Review(rows=(), unavailable=True)

    def review(self, payload):
        candidates = [(i, text) for i, text in enumerate(payload.sources, 1) if text.strip()]
        return compare((i, text, candidates, False) for i, text in enumerate(payload.subjects, 1))


class EvidenceMapping(SemanticSkill):
    ID = "grc.evidence_mapping"


class ControlGap(SemanticSkill):
    ID = "grc.control_gap_semantic"

    def review(self, payload):
        return super().review(Comparison(subjects=payload.sources, sources=payload.subjects))


class Consistency(SemanticSkill):
    ID = "report.semantic_consistency"

    def review(self, payload):
        findings = [(i, text) for i, text in enumerate(payload.sources, 1) if text.strip()]
        return compare((i, text, findings, True) for i, text in enumerate(payload.subjects, 1))


class Grounding(SemanticSkill):
    ID = "report.citation_grounding"

    def review(self, payload):
        headers = [set(_CODE.findall(text.partition(" | ")[0].upper())) for text in payload.sources]
        pairs, rows = [], []
        for pos, statement in enumerate(payload.subjects, 1):
            claim = _CODE.sub("", statement).strip()
            for code in dict.fromkeys(_CODE.findall(statement.upper())):
                matches = [(i, text) for i, (codes, text) in enumerate(zip(headers, payload.sources), 1)
                           if code in codes or (":" not in code and any(c.startswith(code + ":") for c in codes))]
                if not matches or not re.search(r"[^\W\d_]{3}", claim):
                    rows.append(Decision(position=pos, reason="unknown_code" if not matches else "no_claim"))
                else:
                    rows.append(None)
                    pairs.append((pos, claim, matches, True))
        scored = iter(compare(pairs))
        return [next(scored) if row is None else row for row in rows]


SEMANTIC = (EvidenceMapping, ControlGap, Consistency, Grounding)


def caption(value):
    if value.unavailable:
        return "E5 no disponible. Revisión semántica omitida."
    if not value.rows:
        return "Sin elementos para contrastar."
    reasons = {"weak": "afinidad baja", "missing": "sin datos", "polarity": "revisar negación",
               "unknown_code": "código no recuperado", "no_claim": "sin afirmación", "candidate": "afinidad"}
    lines = []
    for row in value.rows:
        target = f" → {row.source} ({row.score:.3f})" if row.source and row.score is not None else ""
        lines.append(f"{row.position}{target} · {reasons[row.reason]}")
    return "Revisión orientativa. " + ", ".join(lines) + "."

