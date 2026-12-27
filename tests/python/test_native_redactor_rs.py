from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest

from src.intelligence.pipeline.guarded_turn import (
    NativeRedactorRs,
    RedactionResult,
    run_guarded_turn,
)


@dataclass
class _FakeSpan:
    stage: str
    metadata: dict[str, Any]


class _FakeSpanCtx:
    def __init__(self, span: _FakeSpan) -> None:
        self._span = span

    def __enter__(self) -> _FakeSpan:
        return self._span

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


class _FakeTrace:
    def __init__(self) -> None:
        self.spans: list[_FakeSpan] = []
        self.risk_score: float | None = None
        self.domain: str | None = None
        self.abstained: bool = False
        self.tokens_per_sec: float = 0.0

    def span(self, stage: str, **metadata: Any) -> _FakeSpanCtx:
        sp = _FakeSpan(stage=stage, metadata=dict(metadata))
        self.spans.append(sp)
        return _FakeSpanCtx(sp)


def test_native_redactor_prefers_py_redact_with_policy_dict() -> None:
    calls: list[tuple[str, str]] = []

    class _FakeNative:
        @staticmethod
        def py_redact_with_policy(text: str, policy: str) -> dict[str, Any]:
            calls.append((text, policy))
            return {
                "redacted_text": "user=[REDACTED_EMAIL] ip=10.10.0.5",
                "findings_count": 1,
                "categories_matched": ["email"],
            }

    adapter = NativeRedactorRs(module=_FakeNative())
    result = adapter.redact(
        "user=admin@corp.local ip=10.10.0.5",
        policy="soc_preserve_ip",
    )

    assert calls == [("user=admin@corp.local ip=10.10.0.5", "soc_preserve_ip")]
    assert result == RedactionResult(
        text="user=[REDACTED_EMAIL] ip=10.10.0.5",
        redacted_count=1,
        entities_detected=("email",),
        backend="redactor_rs",
    )


def test_native_redactor_supports_py_redact_text_fallback_and_object_report() -> None:
    calls: list[tuple[str, bool]] = []

    class _FakeNative:
        @staticmethod
        def py_redact_text(text: str, mask_ipv4: bool) -> Any:
            calls.append((text, mask_ipv4))
            return SimpleNamespace(
                redacted_text="ip=[REDACTED_IP]",
                findings_count=1,
                categories_matched=["ipv4"],
            )

    adapter = NativeRedactorRs(module=_FakeNative())
    res_strict = adapter.redact("ip=192.168.1.38", policy="strict")
    res_soc = adapter.redact("ip=192.168.1.38", policy="soc_preserve_ip")

    assert calls == [("ip=192.168.1.38", True), ("ip=192.168.1.38", False)]
    assert res_strict.entities_detected == ("ipv4",)
    assert res_soc.backend == "redactor_rs"


def test_native_redactor_raises_on_incompatible_module() -> None:
    adapter = NativeRedactorRs(module=SimpleNamespace())

    with pytest.raises(AttributeError):
        adapter.redact("api_key=secret12345678", policy="strict")


def test_run_guarded_turn_fail_closed_when_redactor_errors() -> None:
    class _BrokenRedactor:
        def redact(self, text: str, *, policy: str = "strict") -> RedactionResult:
            raise RuntimeError("bridge failure")

    class _Guard:
        @staticmethod
        def inspect(text: str, *, stage: str) -> Any:
            return SimpleNamespace(
                allowed=True,
                risk_score=0.1,
                provider="onnx_cpu",
                signals=[],
                model_dump=lambda: {"allowed": True, "risk_score": 0.1},
            )

    bundle = SimpleNamespace(
        safety_guard=_Guard(),
        router=SimpleNamespace(),
        reranker=SimpleNamespace(),
    )
    trace = _FakeTrace()

    def _fail_llm(*_args: Any, **_kwargs: Any) -> tuple[str, float]:
        raise AssertionError("LLM should not be called when redactor fails")

    out = run_guarded_turn(
        query="api_key=secret12345678",
        chunks=[{"chunk_id": "c1", "text": "ctx", "score": 1.0}],
        bundle=bundle,  # type: ignore[arg-type]
        trace=trace,
        llm_generate_fn=_fail_llm,
        schema_validate_fn=lambda raw: {"raw": raw},
        redactor=_BrokenRedactor(),
        redaction_policy="strict",
    )

    assert out["blocked"] is True
    assert out["reason"] == "redactor_unavailable"
    assert trace.abstained is True
    assert trace.spans[-1].metadata["backend"] == "fail_closed"
    assert trace.spans[-1].metadata["error_type"] == "RuntimeError"


def test_native_redactor_real_module_if_installed() -> None:
    pytest.importorskip("redactor_rs")
    adapter = NativeRedactorRs()
    res = adapter.redact(
        "user=admin@corp.local api_key=sk_live_9999999999999999 ip=10.10.0.5",
        policy="soc_preserve_ip",
    )
    assert res.backend == "redactor_rs"
    assert res.redacted_count >= 2
    assert "10.10.0.5" in res.text
    assert "admin@corp.local" not in res.text
