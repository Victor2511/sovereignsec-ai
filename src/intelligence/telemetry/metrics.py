from __future__ import annotations

import json
import math
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(ordered[lo])
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo))


@dataclass
class StageTiming:
    stage: str
    duration_ms: float
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass
class TelemetryEvent:
    trace_id: str
    timestamp_unix: float
    model_id: str
    task: str
    backend: str
    abstained: bool
    schema_valid: bool
    tokens_generated: int = 0
    prompt_chars: int = 0
    total_ms: float = 0.0
    error: str | None = None
    stages: list[StageTiming] = field(default_factory=list)

    @property
    def tokens_per_sec(self) -> float:
        gen_ms = self.stage_ms("llm_generate")
        if gen_ms <= 0.0 or self.tokens_generated <= 0:
            return 0.0
        return (self.tokens_generated / gen_ms) * 1000.0

    def stage_ms(self, stage_name: str) -> float:
        return sum(s.duration_ms for s in self.stages if s.stage == stage_name)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["tokens_per_sec"] = round(self.tokens_per_sec, 3)
        return payload


class TelemetryTracer:
    """Recolector ligero de trazas por etapa con exportación JSONL y resumen de cuellos."""

    def __init__(
        self,
        *,
        output_jsonl: Path | None = None,
        max_events_in_memory: int = 5000,
    ) -> None:
        self.output_jsonl = output_jsonl
        self.max_events_in_memory = max_events_in_memory
        self._events: list[TelemetryEvent] = []
        if self.output_jsonl is not None:
            self.output_jsonl.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def trace_run(
        self,
        *,
        model_id: str,
        task: str,
        backend: str,
        trace_id: str | None = None,
    ) -> Iterator[TelemetryEvent]:
        event = TelemetryEvent(
            trace_id=trace_id or uuid.uuid4().hex[:16],
            timestamp_unix=time.time(),
            model_id=model_id,
            task=task,
            backend=backend,
            abstained=False,
            schema_valid=False,
        )
        t0 = time.perf_counter()
        try:
            yield event
        except Exception as exc:
            event.error = f"{type(exc).__name__}:{exc}"
            event.abstained = True
            raise
        finally:
            event.total_ms = (time.perf_counter() - t0) * 1000.0
            self.record(event)

    @staticmethod
    @contextmanager
    def stage(
        event: TelemetryEvent,
        stage_name: str,
        **metadata: object,
    ) -> Iterator[None]:
        t0 = time.perf_counter()
        try:
            yield
        finally:
            elapsed = (time.perf_counter() - t0) * 1000.0
            event.stages.append(
                StageTiming(stage=stage_name, duration_ms=elapsed, metadata=metadata)
            )

    def record(self, event: TelemetryEvent) -> None:
        self._events.append(event)
        if len(self._events) > self.max_events_in_memory:
            self._events = self._events[-self.max_events_in_memory :]
        if self.output_jsonl is not None:
            with self.output_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

    def summarize_bottlenecks(self) -> dict[str, object]:
        if not self._events:
            return {"count": 0, "stages": {}, "bottleneck_stage": None}

        stage_buckets: dict[str, list[float]] = {}
        totals: list[float] = []
        tps_values: list[float] = []
        abstentions = 0
        errors = 0

        for ev in self._events:
            totals.append(ev.total_ms)
            if ev.abstained:
                abstentions += 1
            if ev.error:
                errors += 1
            tps = ev.tokens_per_sec
            if tps > 0:
                tps_values.append(tps)
            for st in ev.stages:
                stage_buckets.setdefault(st.stage, []).append(st.duration_ms)

        total_sum = sum(totals) or 1.0
        stage_summary: dict[str, dict[str, float]] = {}
        bottleneck_stage: str | None = None
        bottleneck_share = -1.0

        for name, vals in stage_buckets.items():
            avg_ms = sum(vals) / len(vals)
            share = sum(vals) / total_sum
            stage_summary[name] = {
                "count": float(len(vals)),
                "avg_ms": round(avg_ms, 2),
                "p95_ms": round(_percentile(vals, 95), 2),
                "share_of_total": round(share, 4),
            }
            if share > bottleneck_share:
                bottleneck_share = share
                bottleneck_stage = name

        return {
            "count": len(self._events),
            "abstention_rate": round(abstentions / len(self._events), 4),
            "error_rate": round(errors / len(self._events), 4),
            "total_avg_ms": round(sum(totals) / len(totals), 2),
            "total_p95_ms": round(_percentile(totals, 95), 2),
            "tokens_per_sec_avg": round(sum(tps_values) / len(tps_values), 2)
            if tps_values
            else 0.0,
            "bottleneck_stage": bottleneck_stage,
            "stages": stage_summary,
        }
