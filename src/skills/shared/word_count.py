"""Operación local y determinista para comprobar el contrato de skills."""

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill, SkillContext


class Document(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    text: str = Field(repr=False)


class Count(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    words: int = Field(ge=0)


class WordCount(BaseSkill[Document, Count]):
    def __init__(self) -> None:
        super().__init__("shared.word_count", Document, Count)

    def run(self, payload: Document, context: SkillContext) -> Count:
        return Count(words=len(payload.text.split()))
