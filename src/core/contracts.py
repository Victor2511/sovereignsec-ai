"""Mensajes de una capacidad. El dominio concreta los tipos de entrada y salida."""

from typing import Annotated, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from src.state.security_state import ProfileType

from .constants import AGENT_ID_PATTERN, SKILL_ID_PATTERN

Payload = TypeVar("Payload")
SkillId = Annotated[str, Field(pattern=SKILL_ID_PATTERN)]


class _Contract(BaseModel):
    model_config = ConfigDict(
        frozen=True, strict=True, extra="forbid", hide_input_in_errors=True,
    )


class SkillContext(_Contract):
    """Metadatos de la llamada. Los identificadores no conceden permisos."""

    agent_id: str = Field(pattern=AGENT_ID_PATTERN)
    skill_id: SkillId
    profile: ProfileType


class SkillRequest(_Contract, Generic[Payload]):
    context: SkillContext
    payload: Payload = Field(repr=False)


class SkillResult(_Contract, Generic[Payload]):
    context: SkillContext
    output: Payload = Field(repr=False)
