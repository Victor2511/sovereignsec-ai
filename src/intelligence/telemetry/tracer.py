from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator

from src.intelligence.models_onnx import (
    GuardVerdict,
    OnnxBundle,
    RankedChunk,
    RouteDecision,
)


@dataclass
class StageSpan:
    stage: str
    duration_ms: float
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineTrace:
    trace_id: str
    profile: str
    spans: list[StageSpan] = field(default_factory=list)
    domain: str | None = None
    risk_score: float | None = None
    abstained: bool = False
    tokens_per_sec: float = 0.0
    _start_perf: float = field(default_factory=time.perf_counter, repr=False)

    def record_span(self, stage: str, duration_ms: float, **metadata: Any) -> None:
        self.spans.append(
            StageSpan(
                stage=stage,
                duration_ms=round(float(duration_ms), 4),
                metadata=metadata,
            )
        )

    @contextmanager
    def span(self, stage: str, **metadata: Any) -> Iterator[None]:
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.record_span(stage, (time.perf_counter() - t0) * 1000.0, **metadata)

    def to_jsonl_record(self) -> dict[str, Any]:
        total_ms = round((time.perf_counter() - self._start_perf) * 1000.0, 4)
        return {
            "trace_id": self.trace_id,
            "profile": self.profile,
            "total_ms": total_ms,
            "abstained": self.abstained,
            "tokens_per_sec": self.tokens_per_sec,
            "domain": self.domain,
            "risk_score": self.risk_score,
            "stages": [
                {
                    "stage": s.stage,
                    "duration_ms": s.duration_ms,
                    **({"meta": s.metadata} if s.metadata else {}),
                }
                for s in self.spans
            ],
        }
