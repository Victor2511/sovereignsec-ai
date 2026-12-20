"""Tipos públicos para las preguntas y respuestas del caso."""

from dataclasses import dataclass
from typing import Literal


CaseMode = Literal["auto", "field", "report"]


@dataclass(frozen=True)
class CaseAnswer:
    text: str
    mode: Literal["field", "report"]
    focus_pid: str | None = None
