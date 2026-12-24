from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from src.core_ai.functions import (
    FunctionAdapters,
    analizar_evidencia,
    detectar_anomalia,
    generar_informe,
)
from src.core_ai.validators import ValidationPolicy


class _ReplayRunner:
    def __init__(self, result: FunctionResult) -> None:
        self._result = result
        self.audit_db = None

    def run_onnx(
        self,
        task: str,
        context: dict[str, Any],
        *,
        manifest: Any = None,
        profile: str = "full",
        level: int | ReasoningLevel = 0,
    ) -> FunctionResult:
        return self._result.model_copy(deep=True)


def _percentile_p95(samples_ms: list[float]) -> float:
    ordered = sorted(samples_ms)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def test_phase4_abstention_eval_suite_and_p95() -> None:
    eval_path = Path(__file__).resolve().parents[2] / "data" / "evals" / "phase4_abstention_eval.json"
    suite = json.loads(eval_path.read_text(encoding="utf-8"))
    budget_p95_ms = float(suite.get("p95_budget_ms", 250.0))

    latencies_ms: list[float] = []
    mismatches: list[str] = []

    for case in suite["cases"]:
        policy_cfg = case.get("policy", {})
        policy = ValidationPolicy(
            min_confidence=float(policy_cfg.get("min_confidence", 0.0)),
            require_evidence_refs=bool(policy_cfg.get("require_evidence_refs", True)),
            require_counter_evidence_on_deep=bool(
                policy_cfg.get("require_counter_evidence_on_deep", False)
            ),
            disallow_fallback_kernel_in_full=bool(
                policy_cfg.get("disallow_fallback_kernel_in_full", False)
            ),
        )

        raw_runner = case.get("runner_result")
        runner_obj = (
            FunctionResult.model_validate(raw_runner)
            if isinstance(raw_runner, dict)
            else FunctionResult(
                function_name=case["function"],
                profile=case["profile"],
                level_used=ReasoningLevel(int(case["level"])),
                abstained=True,
                abstention_reason="fixture_default",
            )
        )
        adapters = FunctionAdapters(
            runner=_ReplayRunner(runner_obj),
            validation_policy=policy,
        )

        profile = case["profile"]
        level = ReasoningLevel(int(case["level"]))
        inputs = case["inputs"]

        t0 = time.perf_counter()
        fn = case["function"]
        if fn == "analizar_evidencia":
            result = analizar_evidencia(inputs["evidence_items"], adapters, profile=profile, level=level)
        elif fn == "detectar_anomalia":
            result = detectar_anomalia(inputs["telemetry"], adapters, profile=profile, level=level)
        elif fn == "generar_informe":
            findings = [FunctionResult.model_validate(f) for f in inputs["findings"]]
            result = generar_informe(findings, adapters, profile=profile, level=level)
        else:
            raise AssertionError(f"Unsupported eval function: {fn}")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        expected = case["expected"]
        if result.abstained is not bool(expected["abstained"]):
            mismatches.append(
                f"{case['id']}: abstained={result.abstained} != {expected['abstained']} (reason={result.abstention_reason})"
            )
        reason_sub = expected.get("reason_contains")
        if reason_sub:
            actual_reason = result.abstention_reason or ""
            if reason_sub not in actual_reason:
                mismatches.append(
                    f"{case['id']}: reason='{actual_reason}' missing '{reason_sub}'"
                )
        if "level_used" in expected and int(result.level_used) != int(expected["level_used"]):
            mismatches.append(
                f"{case['id']}: level_used={int(result.level_used)} != {expected['level_used']}"
            )

    assert not mismatches, "Eval mismatches:\n" + "\n".join(mismatches)
    p95 = _percentile_p95(latencies_ms)
    assert p95 <= budget_p95_ms, f"p95 latency {p95:.2f}ms exceeded budget {budget_p95_ms:.2f}ms"
