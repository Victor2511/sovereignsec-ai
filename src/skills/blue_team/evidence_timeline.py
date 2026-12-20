"""Orden cronológico estable de referencias sin contenido de eventos."""

from datetime import datetime, timezone
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from src.core import BaseSkill, SkillContext

Stamp = AwareDatetime | Literal["missing", "invalid", "no_timezone"]


class EvidenceDates(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    dates: tuple[Stamp, ...]
    truncated: bool = False


class Timeline(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    total: int
    ordered: tuple[tuple[int, AwareDatetime], ...]
    missing: tuple[int, ...]
    invalid: tuple[int, ...]
    no_timezone: tuple[int, ...]
    truncated: bool


class EvidenceTimeline(BaseSkill[EvidenceDates, Timeline]):
    ID = "blue_team.evidence_timeline"

    def __init__(self):
        super().__init__(self.ID, EvidenceDates, Timeline)

    def run(self, payload: EvidenceDates, context: SkillContext) -> Timeline:
        dated = []
        issues = {"missing": [], "invalid": [], "no_timezone": []}
        for index, value in enumerate(payload.dates, 1):
            if isinstance(value, datetime):
                try:
                    dated.append((index, value.astimezone(timezone.utc)))
                except (OverflowError, ValueError):
                    issues["invalid"].append(index)
            else:
                issues[value].append(index)
        dated.sort(key=lambda row: row[1])
        return Timeline(
            total=len(payload.dates), ordered=tuple(dated), truncated=payload.truncated,
            missing=tuple(issues["missing"]), invalid=tuple(issues["invalid"]),
            no_timezone=tuple(issues["no_timezone"]),
        )
