from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from src.storage.audit_db import AuditDB

from .config import SLMProfileConfig, load_slm_config, load_slm_manifest
from .schemas import (
    SLMArtifactManifest,
    SLMRequest,
    SLMResponse,
    compute_file_sha256,
)

_FLAG_PATTERN = re.compile(r"(?:HTB|FLAG|CTF|THM)\{[^}\s]{1,128}\}", re.IGNORECASE)


class SLMArtifactError(RuntimeError):
    """Error de integridad o disponibilidad del artefacto SLM."""


class SLMBackendAdapter(Protocol):
    """Contrato para motores locales (llama.cpp, ONNX Runtime, stubs de prueba)."""

    def generate(
        self,
        *,
        manifest: SLMArtifactManifest,
        request: SLMRequest,
        config: SLMProfileConfig,
    ) -> dict[str, Any] | SLMResponse: ...


def detect_invented_flags(texts: list[str], *, allowed_context: str = "") -> bool:
    """Detecta tokens tipo FLAG/HTB/CTF que no aparecían en el contexto saneado."""
    allowed_matches = {m.lower() for m in _FLAG_PATTERN.findall(allowed_context)}
    for line in texts:
        for match in _FLAG_PATTERN.findall(line):
            if match.lower() not in allowed_matches:
                return True
    return False


def verify_slm_artifact(
    manifest: SLMArtifactManifest,
    *,
    config: SLMProfileConfig,
    audit_db: AuditDB | None = None,
    task: str = "slm_verify",
) -> str:
    """Valida ruta, tamaño y SHA-256 del artefacto SLM antes de inferir."""
    artifact = Path(manifest.artifact_path)
    if not artifact.is_file():
        reason = f"artifact_missing:{artifact}"
        _log_audit(audit_db, "slm_artifact_blocked", task, config, manifest, reason)
        raise SLMArtifactError(reason)

    actual_size = artifact.stat().st_size
    if manifest.expected_bytes is not None and actual_size != manifest.expected_bytes:
        reason = f"artifact_size_mismatch:expected={manifest.expected_bytes},actual={actual_size}"
        _log_audit(audit_db, "slm_artifact_blocked", task, config, manifest, reason)
        raise SLMArtifactError(reason)

    computed_sha = compute_file_sha256(artifact)
    if config.enforce_sha256 and computed_sha.lower() != manifest.sha256_hex.lower():
        reason = f"artifact_sha256_mismatch:expected={manifest.sha256_hex},actual={computed_sha}"
        _log_audit(audit_db, "slm_artifact_blocked", task, config, manifest, reason)
        raise SLMArtifactError(reason)

    _log_audit(audit_db, "slm_artifact_verified", task, config, manifest, computed_sha)
    return computed_sha


def _log_audit(
    audit_db: AuditDB | None,
    event_type: str,
    task: str,
    config: SLMProfileConfig,
    manifest: SLMArtifactManifest | None,
    detail: str,
) -> None:
    if audit_db is None:
        return
    try:
        audit_db.log_event(
            event_type=event_type,
            task=task,
            profile=config.profile,
            level=int(ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS),
            details={
                "model_id": manifest.model_id if manifest else "unconfigured",
                "detail": detail,
            },
        )
    except Exception:
        # La auditoría no debe enmascarar el fallo de compuerta del runtime.
        pass


def _parse_json_payload(raw_text: str) -> dict[str, Any] | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        lines = [ln for ln in candidate.splitlines() if not ln.strip().startswith("```")]
        candidate = "\n".join(lines).strip()
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


@dataclass
class SLMRuntime:
    """Orquestador local fail-closed para el SLM 3B-4B fuera de Ollama."""

    config: SLMProfileConfig = field(default_factory=load_slm_config)
    manifest: SLMArtifactManifest | None = None
    backend: SLMBackendAdapter | None = None
    audit_db: AuditDB | None = None
    strict_manifest: bool = True
    _verified_sha256: str | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.manifest is None:
            self.manifest = load_slm_manifest(self.config.manifest_path)

    def ensure_ready(self, *, task: str = "slm_init") -> str | None:
        """Verifica el manifiesto y los pesos una sola vez por hash."""
        if self.manifest is None:
            msg = f"slm_manifest_missing:{self.config.manifest_path}"
            if self.strict_manifest:
                raise SLMArtifactError(msg)
            return None

        digest = verify_slm_artifact(
            self.manifest,
            config=self.config,
            audit_db=self.audit_db,
            task=task,
        )
        self._verified_sha256 = digest
        return digest

    def infer(self, request: SLMRequest) -> SLMResponse:
        started = time.perf_counter()
        effective_profile = self.config.profile
        effective_level = request.level
        if effective_profile == "lite" and effective_level == ReasoningLevel.LEVEL_2_DEEP_CORRELATION:
            effective_level = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS

        model_id = self.manifest.model_id if self.manifest else "sovereignsec-slm-unconfigured"

        if request.require_abstention_on_missing_evidence and not request.evidence_refs:
            return SLMResponse(
                model_id=model_id,
                task=request.task,
                profile=effective_profile,
                level_used=effective_level,
                observed_facts=[],
                hypotheses=[],
                counter_evidence=[],
                evidence_refs=[],
                confidence=0.0,
                abstained=True,
                abstention_reason="missing_evidence_refs",
                latency_ms=(time.perf_counter() - started) * 1000.0,
                raw_schema_valid=True,
            )

        try:
            self.ensure_ready(task=request.task)
        except SLMArtifactError as exc:
            return SLMResponse(
                model_id=model_id,
                task=request.task,
                profile=effective_profile,
                level_used=effective_level,
                abstained=True,
                abstention_reason=str(exc),
                latency_ms=(time.perf_counter() - started) * 1000.0,
                raw_schema_valid=True,
            )

        if self.backend is None or self.manifest is None:
            return SLMResponse(
                model_id=model_id,
                task=request.task,
                profile=effective_profile,
                level_used=effective_level,
                abstained=True,
                abstention_reason="slm_backend_not_configured",
                latency_ms=(time.perf_counter() - started) * 1000.0,
                raw_schema_valid=True,
            )

        raw_out = self.backend.generate(
            manifest=self.manifest,
            request=request,
            config=self.config,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        if isinstance(raw_out, SLMResponse):
            response = raw_out.model_copy(
                update={
                    "model_id": model_id,
                    "task": request.task,
                    "profile": effective_profile,
                    "level_used": effective_level,
                    "latency_ms": raw_out.latency_ms or elapsed_ms,
                }
            )
        else:
            raw_text = raw_out.get("raw_json")
            parsed = _parse_json_payload(raw_text) if isinstance(raw_text, str) else raw_out
            if not isinstance(parsed, dict):
                return SLMResponse(
                    model_id=model_id,
                    task=request.task,
                    profile=effective_profile,
                    level_used=effective_level,
                    abstained=True,
                    abstention_reason="invalid_slm_json_schema",
                    latency_ms=elapsed_ms,
                    raw_schema_valid=False,
                )

            facts = [str(x) for x in (parsed.get("observed_facts") or [])]
            hyps = [str(x) for x in (parsed.get("hypotheses") or [])]
            counter = [str(x) for x in (parsed.get("counter_evidence") or [])]
            conf_raw = parsed.get("confidence", 0.0)
            try:
                conf = max(0.0, min(1.0, float(conf_raw)))
            except (TypeError, ValueError):
                conf = 0.0

            abstained = bool(parsed.get("abstained", False))
            reason = parsed.get("abstention_reason")

            response = SLMResponse(
                model_id=model_id,
                task=request.task,
                profile=effective_profile,
                level_used=effective_level,
                observed_facts=facts,
                hypotheses=hyps,
                counter_evidence=counter,
                evidence_refs=list(request.evidence_refs),
                confidence=conf,
                abstained=abstained,
                abstention_reason=str(reason) if reason else None,
                latency_ms=elapsed_ms,
                tokens_generated=int(parsed.get("tokens_generated", 0) or 0),
                raw_schema_valid=True,
            )

        invented = False if request.allow_flag_generation else detect_invented_flags(
            response.observed_facts + response.hypotheses + response.counter_evidence,
            allowed_context=request.sanitized_context,
        )
        if invented:
            response = response.model_copy(
                update={
                    "observed_facts": [],
                    "hypotheses": [],
                    "abstained": True,
                    "abstention_reason": "invented_flags_detected",
                    "invented_flags_detected": True,
                }
            )

        if not response.abstained and not response.observed_facts:
            response = response.model_copy(
                update={
                    "abstained": True,
                    "abstention_reason": "missing_observed_facts",
                }
            )

        return response

    def to_function_result(self, response: SLMResponse) -> FunctionResult:
        """Adapta SLMResponse al contrato unificado de src/core_ai/contracts.py."""
        return FunctionResult(
            function_name=response.task,
            profile=response.profile,
            level_used=response.level_used,
            observed_facts=list(response.observed_facts),
            hypotheses=list(response.hypotheses),
            counter_evidence=list(response.counter_evidence),
            evidence_refs=list(response.evidence_refs),
            confidence=response.confidence,
            abstained=response.abstained,
            abstention_reason=response.abstention_reason,
            payload={
                "model_id": response.model_id,
                "artifact_sha256": self._verified_sha256,
                "latency_ms": response.latency_ms,
                "tokens_generated": response.tokens_generated,
                "invented_flags_detected": response.invented_flags_detected,
                "raw_schema_valid": response.raw_schema_valid,
            },
        )
