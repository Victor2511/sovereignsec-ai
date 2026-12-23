"""Contratos estrictos de entrada, salida y abstención."""

from typing import Literal
from pydantic import BaseModel, Field

FunctionName = Literal[
    "analizar_evidencia",
    "detectar_anomalia",
    "evaluar_ai_safety",
    "mapear_grc",
    "generar_informe",
]

class FunctionResult(BaseModel):
    fn: FunctionName
    abstained: bool = False
    confidence: float = Field(ge=0.0, le=1.0)
    observed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)
    model_hash: str = "unversioned"
