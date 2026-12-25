from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from src.core_ai.contracts import EvidenceRef, ReasoningLevel

SLMRuntimeBackend = Literal["llama_cpp", "onnx_runtime", "gguf_merged"]
ProfileName = Literal["full", "lite"]
QuantizationFormat = Literal["Q4_K_M", "Q5_K_M", "Q8_0", "INT8", "FP16"]
TrainingStage = Literal["sft_lora", "qlora_unsloth", "dpo"]
DPORejectReason = Literal[
    "hallucinated_flag",
    "missing_abstention",
    "schema_violation",
    "ungrounded_claim",
]


def compute_file_sha256(path: str | Path) -> str:
    """Calcula el SHA-256 de un artefacto de pesos en bloques para evitar picos de RAM."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class SLMArtifactManifest(BaseModel):
    """Manifiesto versionado y verificable para pesos SLM fuera de Ollama."""

    model_id: str = Field(min_length=1)
    base_architecture: str = Field(min_length=1)
    parameter_scale_b: float = Field(ge=0.5, le=8.0)
    runtime_backend: SLMRuntimeBackend = "llama_cpp"
    quantization: QuantizationFormat = "Q4_K_M"
    artifact_path: str = Field(min_length=1)
    sha256_hex: str = Field(min_length=64, max_length=64)
    expected_bytes: int | None = Field(default=None, gt=0)
    context_window: int = Field(default=4096, ge=512, le=65536)
    training_stages: list[TrainingStage] = Field(default_factory=lambda: ["sft_lora", "dpo"])
    dataset_manifest_sha256: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("sha256_hex", "dataset_manifest_sha256")
    @classmethod
    def _validate_hex_sha256(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
            raise ValueError("sha256 must be a 64-character hexadecimal string")
        return normalized


class SLMGenerationParams(BaseModel):
    """Hiperparámetros deterministas por defecto para inferencia local."""

    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, ge=0.0, le=1.0)
    top_k: int = Field(default=40, ge=1, le=200)
    repeat_penalty: float = Field(default=1.1, ge=1.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=64, le=8192)
    gpu_layers: int = Field(default=-1, ge=-1)
    cpu_threads: int = Field(default=4, ge=1, le=128)
    seed: int = Field(default=2027, ge=0)
    vram_budget_mb: int = Field(default=4096, ge=512)
    p95_latency_budget_ms: float = Field(default=1500.0, gt=0.0)


class DPOPreferencePair(BaseModel):
    """Par de preferencia para DPO centrado en abstención y trazabilidad."""

    id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    prompt: str = Field(min_length=1)
    chosen: str = Field(min_length=1)
    rejected: str = Field(min_length=1)
    reject_reason: DPORejectReason = "missing_abstention"
    requires_abstention: bool = True
    dataset_manifest_sha256: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("dataset_manifest_sha256")
    @classmethod
    def _validate_manifest_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
            raise ValueError("dataset_manifest_sha256 must be a 64-character hex string")
        return normalized


class DPOBatchManifest(BaseModel):
    """Metadatos de lote DPO para enlazar con SLMArtifactManifest."""

    batch_id: str = Field(min_length=1)
    pair_count: int = Field(ge=0)
    jsonl_sha256: str = Field(min_length=64, max_length=64)
    parent_dataset_manifest_sha256: str = Field(min_length=64, max_length=64)
    reasons_summary: dict[DPORejectReason, int] = Field(default_factory=dict)


class SLMRequest(BaseModel):
    """Petición estructurada hacia el SLM 3B-4B sin fuga de PII ni secretos."""

    task: str = Field(min_length=1)
    profile: ProfileName = "full"
    level: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS
    query: str = Field(min_length=1)
    sanitized_context: str = ""
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    allow_flag_generation: bool = False
    require_abstention_on_missing_evidence: bool = True
    params: SLMGenerationParams = Field(default_factory=SLMGenerationParams)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SLMResponse(BaseModel):
    """Salida validable del SLM con separación epistémica y compuerta de abstención."""

    model_id: str
    task: str
    profile: ProfileName = "full"
    level_used: ReasoningLevel = ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS
    observed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    counter_evidence: list[str] = Field(default_factory=list)
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    abstained: bool = False
    abstention_reason: str | None = None
    invented_flags_detected: bool = False
    latency_ms: float = Field(default=0.0, ge=0.0)
    tokens_generated: int = Field(default=0, ge=0)
    raw_schema_valid: bool = True


class SLMBenchmarkRecord(BaseModel):
    """Registro comparable entre el SLM propio y la línea base (ej. pentest-coder)."""

    case_id: str
    candidate_model: str
    baseline_model: str = "pentest-coder:latest"
    schema_valid: bool
    abstention_accurate: bool
    citation_grounded: bool
    flag_hallucination_free: bool
    latency_ms: float = Field(ge=0.0)
    vram_peak_mb: float | None = Field(default=None, ge=0.0)
    notes: str = ""
