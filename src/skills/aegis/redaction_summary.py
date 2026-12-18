"""Recuento de sustituciones efectivas en la ejecución actual."""

from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, PositiveInt

from src.core import BaseSkill, SkillContext

Category = Literal[
    "email", "ipv4_private", "ipv6_internal", "api_key_or_token", "cedula_ve",
    "private_key", "phone", "address", "person_name",
]


class RedactionCounts(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    counts: tuple[tuple[Category, PositiveInt], ...]


class RedactionSummary(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    total: int
    by_category: dict[Category, PositiveInt]


class SummarizeRedactions(BaseSkill[RedactionCounts, RedactionSummary]):
    ID = "aegis.redaction_summary"

    def __init__(self):
        super().__init__(self.ID, RedactionCounts, RedactionSummary)

    def run(self, payload: RedactionCounts, context: SkillContext) -> RedactionSummary:
        counts = Counter()
        for category, count in payload.counts:
            counts[category] += count
        return RedactionSummary(total=counts.total(), by_category=dict(sorted(counts.items())))
