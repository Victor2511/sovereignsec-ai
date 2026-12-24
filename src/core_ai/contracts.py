from __future__ import annotations

from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class ReasoningLevel(IntEnum):
    LEVEL_0_DETERMINISTIC = 0
    LEVEL_1_SHORT_SYNTHESIS = 1
    LEVEL_2_DEEP_CORRELATION = 2


class EvidenceRef(BaseModel):
    source: str
    locator: str
    sha256: str | None = None


class FunctionResult(BaseModel):
    function_name: str
    profile: Literal["full", "lite"] = "full"
    level_used: ReasoningLevel = ReasoningLevel.LEVEL_0_DETERMINISTIC
    observed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    counter_evidence: list[str] = Field(default_factory=list)
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    abstained: bool = False
    abstention_reason: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
