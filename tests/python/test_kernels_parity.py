from __future__ import annotations

import math
import random
from typing import Any

import pytest

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from src.core_ai.functions import (
    FunctionAdapters,
    detectar_anomalia,
    mapear_grc,
)
from src.intelligence import kernels_bridge as kb
from src.intelligence.kernels_bridge import (
    NativeKernelBridge,
    default_kernel_library_path,
)


class _RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _record(self, task: str, context: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((task, context))
        return {
            "summary": f"ok:{task}",
            "confidence": 0.95,
            "claims": [],
            "counter_evidence": [],
        }

    def run(self, task: str, context: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._record(task, context)

    def __call__(self, task: str, context: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._record(task, context)


class _StaticRetriever:
    def __init__(self, hits: list[dict[str, Any]]) -> None:
        self._hits = hits

    def retrieve(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        return self._hits[:top_k]


def _make_fallback_bridge(tmp_path: Any) -> NativeKernelBridge:
    return NativeKernelBridge(tmp_path / "missing_kernel_binary")


def _extract_context(runner: _RecordingRunner, result: FunctionResult) -> dict[str, Any]:
    if runner.calls:
        return runner.calls[-1][1]
    meta = getattr(result, "metadata", None)
    if isinstance(meta, dict) and isinstance(meta.get("context"), dict):
        return meta["context"]
    return {}


def test_parity_dot_and_cosine_against_fallback(tmp_path: Any) -> None:
    lib_path = default_kernel_library_path()
    if not lib_path.exists():
        pytest.skip(f"native kernel library not built at {lib_path}")

    native = NativeKernelBridge(lib_path)
    if not native.status.available:
        pytest.skip(f"native bridge unavailable: {native.status.load_error}")

    fallback = _make_fallback_bridge(tmp_path)
    assert fallback.status.backend == "python_fallback"

    rng = random.Random(20261224)
    cases: list[tuple[list[float], list[float]]] = [
        ([], []),
        ([0.0, 0.0, 0.0], [1.0, 2.0, 3.0]),
        ([0.0, 0.0], [0.0, 0.0]),
        ([1.0, -2.0, 3.5], [1.0, -2.0, 3.5]),
        ([1.0, 0.0], [0.0, 1.0]),
        ([1e-3, -2e-3, 4e-3, -5e-3], [7e-3, 3e-3, -1e-3, 2e-3]),
    ]
    for dim in (1, 7, 16, 64, 128, 384):
        a = [rng.uniform(-5.0, 5.0) for _ in range(dim)]
        b = [rng.uniform(-5.0, 5.0) for _ in range(dim)]
        cases.append((a, b))

    for a, b in cases:
        dot_native = native.dot_f32(a, b)
        dot_fb = fallback.dot_f32(a, b)
        assert math.isfinite(dot_native)
        assert dot_native == pytest.approx(dot_fb, rel=1e-4, abs=1e-4)

        cos_native = native.cosine_f32(a, b)
        cos_fb = fallback.cosine_f32(a, b)
        assert math.isfinite(cos_native)
        assert cos_native == pytest.approx(cos_fb, rel=1e-4, abs=1e-4)


def test_parity_validation_errors(tmp_path: Any) -> None:
    fallback = _make_fallback_bridge(tmp_path)
    bridges: list[tuple[str, NativeKernelBridge]] = [("fallback", fallback)]

    lib_path = default_kernel_library_path()
    native = NativeKernelBridge(lib_path)
    if native.status.available:
        bridges.append(("native", native))

    for _label, bridge in bridges:
        with pytest.raises(ValueError, match="vector_length_mismatch"):
            bridge.dot_f32([1.0, 2.0], [1.0])
        with pytest.raises(ValueError, match="vector_length_mismatch"):
            bridge.cosine_f32([1.0], [1.0, 2.0])
        with pytest.raises(ValueError, match="kernel_input_contains_nan"):
            bridge.dot_f32([math.nan, 1.0], [1.0, 1.0])
        with pytest.raises(ValueError, match="kernel_input_contains_nan"):
            bridge.cosine_f32([1.0, 2.0], [1.0, math.nan])


def test_functions_hook_records_kernel_backend_and_similarity(tmp_path: Any) -> None:
    fallback = _make_fallback_bridge(tmp_path)
    runner = _RecordingRunner()
    adapters = FunctionAdapters(runner=runner, kernel_bridge=fallback)

    telemetry = {
        "host": "dc01.corp.local",
        "embedding": [1.0, 0.0, 0.0],
        "baseline_embedding": [0.0, 1.0, 0.0],
    }
    res_anom = detectar_anomalia(
        telemetry,
        adapters,
        profile="lite",
        level=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
    )
    assert res_anom.function_name == "detectar_anomalia"
    ctx_anom = _extract_context(runner, res_anom)
    if ctx_anom:
        assert ctx_anom["kernel_bridge"]["backend"] == "python_fallback"
        assert ctx_anom["kernel_similarity"]["dot_f32"] == pytest.approx(0.0, abs=1e-6)
        assert ctx_anom["kernel_similarity"]["cosine_f32"] == pytest.approx(0.0, abs=1e-6)

    retriever = _StaticRetriever(
        [
            {"control_id": "AC-2", "framework": "NIST-800-53", "embedding": [1.0, 0.0, 0.0]},
            {"control_id": "AU-6", "framework": "NIST-800-53", "embedding": [0.6, 0.8, 0.0]},
        ]
    )
    adapters_grc = FunctionAdapters(
        runner=runner,
        retriever=retriever,
        kernel_bridge=fallback,
    )
    res_grc = mapear_grc(
        "auditoria de privilegios",
        adapters_grc,
        top_k=2,
        query_embedding=[1.0, 0.0, 0.0],
    )
    assert res_grc.function_name == "mapear_grc"
    ctx_grc = _extract_context(runner, res_grc)
    if ctx_grc:
        scores = ctx_grc["kernel_similarity"]["scores"]
        assert [s["id"] for s in scores] == ["AC-2", "AU-6"]
        assert scores[0]["cosine_f32"] == pytest.approx(1.0, abs=1e-6)


def test_native_bridge_honors_env_override(monkeypatch: Any, tmp_path: Any) -> None:
    fake_bin = tmp_path / "custom_kernels.dll"
    monkeypatch.setenv("SOVEREIGN_KERNELS_LIB", str(fake_bin))
    assert kb.default_kernel_library_path() == fake_bin
