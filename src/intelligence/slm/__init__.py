"""Contratos, configuración, runtime y presets del SLM local fuera de Ollama."""

from __future__ import annotations

from .config import (
    DEFAULT_ARTIFACT_REL_PATH,
    DEFAULT_MANIFEST_REL_PATH,
    DEFAULT_SLM_BASE_ARCH,
    DEFAULT_SLM_MODEL_ID,
    SLMProfileConfig,
    default_generation_params,
    load_slm_config,
    load_slm_manifest,
    resolve_profile_name,
)
from .runtime import (
    SLMArtifactError,
    SLMBackendAdapter,
    SLMRuntime,
    detect_invented_flags,
    verify_slm_artifact,
)
from .schemas import (
    ProfileName,
    QuantizationFormat,
    SLMArtifactManifest,
    SLMBenchmarkRecord,
    SLMGenerationParams,
    SLMRequest,
    SLMResponse,
    SLMRuntimeBackend,
    TrainingStage,
    compute_file_sha256,
)

__all__ = [
    "DEFAULT_ARTIFACT_REL_PATH",
    "DEFAULT_MANIFEST_REL_PATH",
    "DEFAULT_SLM_BASE_ARCH",
    "DEFAULT_SLM_MODEL_ID",
    "ProfileName",
    "QuantizationFormat",
    "SLMArtifactError",
    "SLMArtifactManifest",
    "SLMBackendAdapter",
    "SLMBenchmarkRecord",
    "SLMGenerationParams",
    "SLMProfileConfig",
    "SLMRequest",
    "SLMResponse",
    "SLMRuntime",
    "SLMRuntimeBackend",
    "TrainingStage",
    "compute_file_sha256",
    "default_generation_params",
    "detect_invented_flags",
    "load_slm_config",
    "load_slm_manifest",
    "resolve_profile_name",
    "verify_slm_artifact",
]
