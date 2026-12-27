from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class SecurityDomain(str, Enum):
    RED_TEAM = "red_team"
    BLUE_TEAM = "blue_team"
    AI_SAFETY = "ai_safety"
    GRC = "grc"
    GENERAL = "general"


class RouteDecision(BaseModel):
    domain: SecurityDomain
    confidence: float = Field(ge=0.0, le=1.0)
    use_slm: bool = True
    provider: Literal["onnx_cuda", "onnx_cpu", "heuristic_fallback"] = "heuristic_fallback"
    latency_ms: float = Field(ge=0.0, default=0.0)


class GuardVerdict(BaseModel):
    allowed: bool
    risk_score: float = Field(ge=0.0, le=1.0)
    signals: list[str] = Field(default_factory=list)
    stage: Literal["pre_redact", "post_redact", "pre_slm", "post_slm"] = "pre_slm"
    provider: Literal["onnx_cuda", "onnx_cpu", "rule_fallback"] = "rule_fallback"
    latency_ms: float = Field(ge=0.0, default=0.0)


class RankedChunk(BaseModel):
    chunk_id: str
    score: float
    text: str
    source: str | None = None
