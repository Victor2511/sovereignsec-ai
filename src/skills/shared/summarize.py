"""Resumen extractivo local de títulos ya saneados y ordenados por prioridad."""

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill, SkillContext


class OrderedTitles(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    titles: tuple[str, ...] = Field(repr=False)


class Summary(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    text: str = Field(repr=False)


class Summarize(BaseSkill[OrderedTitles, Summary]):
    ID = "shared.summarize"

    def __init__(self) -> None:
        super().__init__(self.ID, OrderedTitles, Summary)

    def run(self, payload: OrderedTitles, context: SkillContext) -> Summary:
        entries = []
        for number, title in enumerate(payload.titles, start=1):
            clean = " ".join(title.split())
            if clean:
                entries.append(f"Hallazgo {number} · {clean}")
            if len(entries) == 3:
                break
        return Summary(text="\n".join(entries))
