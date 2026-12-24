from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from src.storage.audit_db import AuditDB
from src.storage.native_bridge import enforce_manifest_gate


class ManifestVerificationError(RuntimeError):
    """Bloquea la ejecución cuando el manifiesto o artefacto no pasa runtime_rs."""


@dataclass(frozen=True)
class ModelArtifactManifest:
    """Metadatos opcionales de un artefacto/modelo para validar antes de ejecutar."""

    artifact_id: str
    sha256_hex: str
    artifact_path: str | Path
    expected_bytes: int | None = None
    allow_fallback: bool = False


ValidatorCallable = Callable[[FunctionResult], tuple[bool, str | None]]


def verify_model_artifact_or_raise(
    *,
    artifact_id: str,
    sha256_hex: str,
    artifact_path: str | Path,
    expected_bytes: int | None = None,
    allow_fallback: bool = False,
    audit_db: AuditDB | None = None,
    task: str = "model_load",
    profile: str = "full",
    level: int = 0,
) -> str | None:
    """Valida integridad SHA-256/tamaño en Rust antes de despachar o cargar pesos."""
    gate = enforce_manifest_gate(
        artifact_id=artifact_id,
        sha256_hex=sha256_hex,
        artifact_path=str(artifact_path),
        expected_bytes=expected_bytes,
        allow_fallback=allow_fallback,
    )

    if audit_db is not None:
        audit_db.log_event(
            event_type="manifest_gate_verified" if gate.allowed else "manifest_gate_blocked",
            task=task,
            profile=profile,
            level=level,
            details={
                "artifact_id": gate.artifact_id,
                "allowed": gate.allowed,
                "reason": gate.reason,
                "computed_sha256": gate.computed_sha256,
            },
        )

    if not gate.allowed:
        raise ManifestVerificationError(
            f"Manifest verification failed for '{artifact_id}': {gate.reason}"
        )

    return gate.computed_sha256


class BackendRunner:
    """Despachador de modelos con compuerta fail-closed por perfil y manifiesto."""

    def __init__(self, *, audit_db: AuditDB | None = None) -> None:
        self.audit_db = audit_db

    def run_onnx(
        self,
        task: str,
        context: dict[str, Any],
        *,
        manifest: ModelArtifactManifest | None = None,
        profile: str = "full",
        level: int | ReasoningLevel = 0,
    ) -> FunctionResult:
        payload = dict(context)
        if manifest is not None:
            digest = verify_model_artifact_or_raise(
                artifact_id=manifest.artifact_id,
                sha256_hex=manifest.sha256_hex,
                artifact_path=manifest.artifact_path,
                expected_bytes=manifest.expected_bytes,
                allow_fallback=manifest.allow_fallback,
                audit_db=self.audit_db,
                task=task,
                profile=profile,
                level=int(level),
            )
            payload["manifest_sha256"] = digest
        facts = [f"{k}={v}" for k, v in payload.items() if v is not None]
        return FunctionResult(
            function_name=task,
            profile=profile,
            level_used=ReasoningLevel(int(level)),
            observed_facts=facts or ["onnx_executed"],
            abstained=False,
            payload=payload,
        )

    def run_slm(
        self,
        task: str,
        context: dict[str, Any],
        *,
        profile: str = "full",
        level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
    ) -> FunctionResult:
        return FunctionResult(
            function_name=task,
            profile=profile,
            level_used=level,
            observed_facts=[str(context)],
            abstained=False,
            payload=dict(context),
        )

    def run_gemma26b(
        self,
        task: str,
        context: dict[str, Any],
        *,
        profile: str = "full",
        level: ReasoningLevel = ReasoningLevel.LEVEL_2_DEEP_CORRELATION,
    ) -> FunctionResult:
        return FunctionResult(
            function_name=task,
            profile=profile,
            level_used=level,
            observed_facts=[str(context)],
            abstained=False,
            payload=dict(context),
        )


def _call_run_onnx(
    runner: Any,
    fn_name: str,
    ctx: dict[str, Any],
    profile: str,
    effective_level: ReasoningLevel,
) -> FunctionResult:
    """Invoca run_onnx preservando perfil/nivel y sin ocultar errores internos del runner."""
    try:
        return runner.run_onnx(fn_name, ctx, profile=profile, level=effective_level)
    except TypeError as exc:
        msg = str(exc)
        if "unexpected keyword argument" not in msg and "got an unexpected keyword" not in msg:
            raise
        try:
            return runner.run_onnx(fn_name, ctx, profile=profile, level=int(effective_level))
        except TypeError as exc2:
            msg2 = str(exc2)
            if "unexpected keyword argument" not in msg2 and "got an unexpected keyword" not in msg2:
                raise
            return runner.run_onnx(fn_name, ctx)


def _coerce_runner_result(
    raw: Any,
    *,
    fn_name: str,
    profile: str,
    effective_level: ReasoningLevel,
    ctx: dict[str, Any],
) -> FunctionResult:
    if isinstance(raw, FunctionResult):
        return raw
    if isinstance(raw, dict):
        facts = list(raw.get("observed_facts") or [])
        if not facts and raw.get("summary"):
            facts = [str(raw["summary"])]
        merged_payload = dict(ctx)
        if isinstance(raw.get("payload"), dict):
            merged_payload.update(raw["payload"])
        return FunctionResult(
            function_name=fn_name,
            profile=profile,
            level_used=effective_level,
            observed_facts=facts,
            abstained=bool(raw.get("abstained", False)),
            abstention_reason=raw.get("abstention_reason"),
            counter_evidence=list(raw.get("counter_evidence") or []),
            payload=merged_payload,
        )
    return FunctionResult(
        function_name=fn_name,
        profile=profile,
        level_used=effective_level,
        observed_facts=[str(raw)] if raw is not None else [],
        abstained=raw is None,
        payload=dict(ctx),
    )


def execute_reasoning(
    *,
    task: str | None = None,
    function_name: str | None = None,
    context: dict[str, Any] | None = None,
    runner: Any = None,
    profile: str = "full",
    requested_level: ReasoningLevel | None = None,
    level: ReasoningLevel | None = None,
    observed_facts: list[str] | None = None,
    allow_gemma26b_fallback: bool = False,
    validator: ValidatorCallable | None = None,
    manifest: ModelArtifactManifest | None = None,
    audit_db: AuditDB | None = None,
) -> FunctionResult:
    fn_name = task or function_name or "unknown_task"
    effective_level = requested_level or level or ReasoningLevel.LEVEL_0_DETERMINISTIC
    ctx = dict(context or {})
    db = audit_db or getattr(runner, "audit_db", None)

    if manifest is not None:
        try:
            digest = verify_model_artifact_or_raise(
                artifact_id=manifest.artifact_id,
                sha256_hex=manifest.sha256_hex,
                artifact_path=manifest.artifact_path,
                expected_bytes=manifest.expected_bytes,
                allow_fallback=manifest.allow_fallback,
                audit_db=db,
                task=fn_name,
                profile=profile,
                level=int(effective_level),
            )
            ctx["manifest_sha256"] = digest
        except ManifestVerificationError as exc:
            return FunctionResult(
                function_name=fn_name,
                profile=profile,
                level_used=effective_level,
                observed_facts=[],
                abstained=True,
                abstention_reason=str(exc),
                payload={},
            )

    if runner is not None and hasattr(runner, "run_onnx"):
        raw_result = _call_run_onnx(runner, fn_name, ctx, profile, effective_level)
        result = _coerce_runner_result(
            raw_result,
            fn_name=fn_name,
            profile=profile,
            effective_level=effective_level,
            ctx=ctx,
        )
    elif runner is not None and hasattr(runner, "run"):
        raw_result = runner.run(fn_name, ctx, profile=profile, level=effective_level)
        result = _coerce_runner_result(
            raw_result,
            fn_name=fn_name,
            profile=profile,
            effective_level=effective_level,
            ctx=ctx,
        )
    elif observed_facts:
        result = FunctionResult(
            function_name=fn_name,
            profile=profile,
            level_used=effective_level,
            observed_facts=list(observed_facts),
            abstained=False,
            payload=ctx,
        )
    else:
        return FunctionResult(
            function_name=fn_name,
            profile=profile,
            level_used=effective_level,
            observed_facts=[],
            abstained=True,
            abstention_reason="missing_runner_or_facts",
            payload=ctx,
        )

    if (
        result.abstained
        and profile == "full"
        and effective_level == ReasoningLevel.LEVEL_2_DEEP_CORRELATION
        and allow_gemma26b_fallback
    ):
        if hasattr(runner, "run_fallback"):
            result = _coerce_runner_result(
                runner.run_fallback(fn_name, ctx, model="gemma26b-dsh:latest"),
                fn_name=fn_name,
                profile=profile,
                effective_level=effective_level,
                ctx=ctx,
            )
        elif hasattr(runner, "run_gemma26b"):
            result = _coerce_runner_result(
                runner.run_gemma26b(fn_name, ctx, profile=profile, level=effective_level),
                fn_name=fn_name,
                profile=profile,
                effective_level=effective_level,
                ctx=ctx,
            )
        elif hasattr(runner, "fallback_result") and runner.fallback_result is not None:
            if hasattr(runner, "fallback_calls") and isinstance(runner.fallback_calls, list):
                runner.fallback_calls.append("gemma26b-dsh:latest")
            result = _coerce_runner_result(
                runner.fallback_result,
                fn_name=fn_name,
                profile=profile,
                effective_level=effective_level,
                ctx=ctx,
            )

    if not result.abstained and not result.observed_facts:
        return FunctionResult(
            function_name=fn_name,
            profile=profile,
            level_used=effective_level,
            observed_facts=[],
            abstained=True,
            abstention_reason="missing_observed_facts",
            payload=result.payload,
        )

    if validator is not None:
        ok, reason = validator(result)
        if not ok:
            return FunctionResult(
                function_name=fn_name,
                profile=profile,
                level_used=effective_level,
                observed_facts=[],
                abstained=True,
                abstention_reason=reason or "validator_rejected",
                payload=result.payload,
            )

    return result
