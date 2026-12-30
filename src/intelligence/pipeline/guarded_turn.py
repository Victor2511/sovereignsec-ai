from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Any, Callable, Protocol, Sequence

from src.intelligence.models_onnx import OnnxBundle, RankedChunk
from src.intelligence.pipeline.domain_profiles import DomainProfile, get_domain_profile


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redacted_count: int
    entities_detected: tuple[str, ...]
    backend: str  # "redactor_rs" | "fail_closed"


class RedactorPort(Protocol):
    def redact(self, text: str, *, policy: str = "strict") -> RedactionResult:
        ...


class NativeRedactorRs:
    """Adaptador fail-closed hacia el crate compilado `redactor_rs` (PyO3)."""

    def __init__(self, module: Any | None = None) -> None:
        if module is None:
            import redactor_rs as _native  # type: ignore[import-not-found]

            module = _native
        self._native = module

    def redact(self, text: str, *, policy: str = "strict") -> RedactionResult:
        if hasattr(self._native, "py_redact_with_policy"):
            report = self._native.py_redact_with_policy(text, policy)
        elif hasattr(self._native, "redact_with_policy"):
            report = self._native.redact_with_policy(text, policy)
        elif hasattr(self._native, "py_redact_text"):
            mask_ipv4 = policy != "soc_preserve_ip"
            report = self._native.py_redact_text(text, mask_ipv4)
        else:
            raise AttributeError("redactor_rs module does not expose a compatible redact function")

        if isinstance(report, dict):
            redacted_text = report.get("redacted_text", text)
            findings_count = report.get("findings_count", 0)
            categories = report.get("categories_matched", ())
        else:
            redacted_text = getattr(report, "redacted_text", text)
            findings_count = getattr(report, "findings_count", 0)
            categories = getattr(report, "categories_matched", ())

        return RedactionResult(
            text=str(redacted_text),
            redacted_count=int(findings_count),
            entities_detected=tuple(str(c) for c in categories),
            backend="redactor_rs",
        )


class _SpanLike(Protocol):
    metadata: dict[str, Any]


class _TraceLike(Protocol):
    spans: list[_SpanLike]
    risk_score: float | None
    domain: str | None
    abstained: bool
    tokens_per_sec: float

    def span(self, stage: str, **metadata: Any) -> AbstractContextManager[Any]:
        ...


def _redact_chunks(
    chunks: list[RankedChunk],
    redactor: RedactorPort,
    *,
    policy: str,
) -> tuple[list[RankedChunk], int, set[str], str]:
    sanitized: list[RankedChunk] = []
    total_redacted = 0
    entities: set[str] = set()
    backend = "redactor_rs"

    for chunk in chunks:
        res = redactor.redact(chunk.text, policy=policy)
        total_redacted += res.redacted_count
        entities.update(res.entities_detected)
        backend = res.backend
        sanitized.append(chunk.model_copy(update={"text": res.text}))

    return sanitized, total_redacted, entities, backend


def _resolve_reranker_provider(bundle: OnnxBundle) -> str:
    loaded = getattr(bundle.reranker, "loaded", None)
    if loaded is not None:
        active = getattr(loaded, "providers_active", ())
        if "CUDAExecutionProvider" in active:
            return "onnx_cuda"
        return "onnx_cpu"
    return "lexical_fallback"


def run_guarded_turn(
    *,
    query: str,
    chunks: Sequence[dict[str, Any] | RankedChunk],
    bundle: OnnxBundle,
    trace: _TraceLike,
    llm_generate_fn: Callable[[str, list[RankedChunk], str], tuple[str, float]],
    schema_validate_fn: Callable[[str], dict[str, Any]],
    redactor: RedactorPort | None = None,
    redaction_policy: str = "strict",
    top_k: int = 5,
    max_context_bytes: int | None = 4096,
    llm_generate_with_profile_fn: (
        Callable[[str, list[RankedChunk], DomainProfile], tuple[str, float]] | None
    ) = None,
) -> dict[str, Any]:
    # 1. Guard pre-SLM (fail-closed)
    with trace.span("onnx_guard", guard_stage="pre_slm"):
        pre_guard = bundle.safety_guard.inspect(query, stage="pre_slm")
    trace.risk_score = pre_guard.risk_score
    trace.spans[-1].metadata.update(
        {
            "allowed": pre_guard.allowed,
            "provider": pre_guard.provider,
            "signals": pre_guard.signals,
        }
    )
    if not pre_guard.allowed:
        trace.abstained = True
        return {
            "blocked": True,
            "reason": "pre_slm_guard",
            "verdict": pre_guard.model_dump(),
        }

    # 2. Redacción de PII/secretos en la query (fail-closed)
    safe_query = query
    if redactor is not None:
        with trace.span("redactor_rs", target="query", policy=redaction_policy):
            try:
                q_res = redactor.redact(query, policy=redaction_policy)
            except Exception as exc:
                trace.abstained = True
                trace.spans[-1].metadata.update(
                    {
                        "backend": "fail_closed",
                        "error_type": type(exc).__name__,
                    }
                )
                return {
                    "blocked": True,
                    "reason": "redactor_unavailable",
                    "error": type(exc).__name__,
                }
        safe_query = q_res.text
        trace.spans[-1].metadata.update(
            {
                "backend": q_res.backend,
                "redacted_count": q_res.redacted_count,
                "entities_detected": list(q_res.entities_detected),
            }
        )

    # 3. Enrutamiento de dominio + perfil especializado
    with trace.span("onnx_route"):
        route = bundle.router.route(safe_query)
    profile = get_domain_profile(route.domain)
    trace.domain = route.domain.value
    trace.spans[-1].metadata.update(
        {
            "domain": route.domain.value,
            "confidence": route.confidence,
            "provider": route.provider,
            "profile_temperature": profile.temperature,
            "profile_max_tokens": profile.max_tokens,
            "response_format": profile.response_format,
            "require_citations_in_context": profile.require_citations_in_context,
        }
    )

    # 4. Reranking RAG con presupuesto de contexto
    with trace.span("onnx_rerank", top_k=top_k):
        ranked, _ = bundle.reranker.rerank(
            safe_query,
            chunks,
            top_k=top_k,
            max_context_bytes=max_context_bytes,
        )
    trace.spans[-1].metadata["provider"] = _resolve_reranker_provider(bundle)

    # 5. Redacción de chunks antes de enviarlos al SLM (fail-closed)
    if redactor is not None and ranked:
        with trace.span("redactor_rs", target="chunks", policy=redaction_policy):
            try:
                ranked, c_count, c_entities, c_backend = _redact_chunks(
                    ranked, redactor, policy=redaction_policy
                )
            except Exception as exc:
                trace.abstained = True
                trace.spans[-1].metadata.update(
                    {
                        "backend": "fail_closed",
                        "error_type": type(exc).__name__,
                    }
                )
                return {
                    "blocked": True,
                    "reason": "redactor_unavailable",
                    "error": type(exc).__name__,
                }
        trace.spans[-1].metadata.update(
            {
                "backend": c_backend,
                "redacted_count": c_count,
                "entities_detected": sorted(c_entities),
            }
        )

    # 6. Generación SLM (con perfil especializado si se provee callback)
    with trace.span(
        "llm_generate",
        domain=route.domain.value,
        temperature=profile.temperature,
        max_tokens=profile.max_tokens,
        response_format=profile.response_format,
    ):
        if llm_generate_with_profile_fn is not None:
            raw_output, tps = llm_generate_with_profile_fn(safe_query, ranked, profile)
        else:
            raw_output, tps = llm_generate_fn(safe_query, ranked, route.domain.value)
    trace.tokens_per_sec = tps

    # 7. Guard post-SLM
    with trace.span("onnx_guard", guard_stage="post_slm"):
        post_guard = bundle.safety_guard.inspect(raw_output, stage="post_slm")
    trace.risk_score = max(trace.risk_score or 0.0, post_guard.risk_score)
    trace.spans[-1].metadata.update(
        {
            "allowed": post_guard.allowed,
            "provider": post_guard.provider,
            "signals": post_guard.signals,
        }
    )
    if not post_guard.allowed:
        trace.abstained = True
        return {
            "blocked": True,
            "reason": "post_slm_guard",
            "verdict": post_guard.model_dump(),
        }

    # 8. Validación de esquema
    with trace.span("schema_validate", response_format=profile.response_format):
        parsed = schema_validate_fn(raw_output)

    return {
        "blocked": False,
        "domain": route.domain.value,
        "profile": {
            "temperature": profile.temperature,
            "max_tokens": profile.max_tokens,
            "response_format": profile.response_format,
            "require_citations_in_context": profile.require_citations_in_context,
        },
        "output": parsed,
    }
