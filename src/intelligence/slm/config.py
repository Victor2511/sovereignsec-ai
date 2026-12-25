from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schemas import ProfileName, SLMArtifactManifest, SLMGenerationParams

DEFAULT_SLM_MODEL_ID = "sovereignsec-slm-3b-v2"
DEFAULT_SLM_BASE_ARCH = "qwen2.5-3b-instruct"
DEFAULT_MANIFEST_REL_PATH = Path("models/slm/manifest.json")
DEFAULT_ARTIFACT_REL_PATH = Path("models/slm/sovereignsec-slm-3b-q4_k_m.gguf")


def _project_root() -> Path:
    # src/intelligence/slm/config.py -> repo root (4 levels up)
    return Path(__file__).resolve().parents[3]


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class SLMProfileConfig:
    """Configuración completa de runtime y políticas para un perfil del SLM."""

    profile: ProfileName
    params: SLMGenerationParams
    manifest_path: Path
    artifact_path: Path
    enforce_sha256: bool = True
    allow_cpu_fallback: bool = True
    prompt_budget_bytes: int = 4096

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "manifest_path": str(self.manifest_path),
            "artifact_path": str(self.artifact_path),
            "enforce_sha256": self.enforce_sha256,
            "allow_cpu_fallback": self.allow_cpu_fallback,
            "prompt_budget_bytes": self.prompt_budget_bytes,
            "params": self.params.model_dump(),
        }


def default_generation_params(profile: ProfileName = "full") -> SLMGenerationParams:
    """Devuelve los hiperparámetros por defecto calibrados para full (8 GB) o lite (CPU)."""
    if profile == "lite":
        return SLMGenerationParams(
            temperature=0.05,
            top_p=0.85,
            top_k=32,
            repeat_penalty=1.1,
            max_tokens=512,
            gpu_layers=0,
            cpu_threads=_env_int("SOVEREIGN_SLM_CPU_THREADS", 4),
            seed=_env_int("SOVEREIGN_SLM_SEED", 2027),
            vram_budget_mb=512,
            p95_latency_budget_ms=_env_float("SOVEREIGN_SLM_P95_BUDGET_MS", 4500.0),
        )

    return SLMGenerationParams(
        temperature=_env_float("SOVEREIGN_SLM_TEMPERATURE", 0.1),
        top_p=_env_float("SOVEREIGN_SLM_TOP_P", 0.9),
        top_k=_env_int("SOVEREIGN_SLM_TOP_K", 40),
        repeat_penalty=_env_float("SOVEREIGN_SLM_REPEAT_PENALTY", 1.1),
        max_tokens=_env_int("SOVEREIGN_SLM_MAX_TOKENS", 1024),
        gpu_layers=_env_int("SOVEREIGN_SLM_GPU_LAYERS", -1),
        cpu_threads=_env_int("SOVEREIGN_SLM_CPU_THREADS", 8),
        seed=_env_int("SOVEREIGN_SLM_SEED", 2027),
        vram_budget_mb=_env_int("SOVEREIGN_SLM_VRAM_BUDGET_MB", 4096),
        p95_latency_budget_ms=_env_float("SOVEREIGN_SLM_P95_BUDGET_MS", 1500.0),
    )


def resolve_profile_name(profile: str | None = None) -> ProfileName:
    candidate = (profile or os.getenv("SOVEREIGN_SLM_PROFILE") or "full").strip().lower()
    return "lite" if candidate == "lite" else "full"


def load_slm_config(
    profile: str | None = None,
    *,
    root_dir: Path | None = None,
) -> SLMProfileConfig:
    """Construye la configuración del SLM aplicando overrides por variables de entorno."""
    resolved_profile = resolve_profile_name(profile)
    base = root_dir or _project_root()

    manifest_env = os.getenv("SOVEREIGN_SLM_MANIFEST_PATH")
    artifact_env = os.getenv("SOVEREIGN_SLM_MODEL_PATH")

    manifest_path = Path(manifest_env) if manifest_env else (base / DEFAULT_MANIFEST_REL_PATH)
    artifact_path = Path(artifact_env) if artifact_env else (base / DEFAULT_ARTIFACT_REL_PATH)

    params = default_generation_params(resolved_profile)
    prompt_budget = 2048 if resolved_profile == "lite" else 4096
    enforce_sha = os.getenv("SOVEREIGN_SLM_ENFORCE_SHA256", "1").strip() not in {"0", "false", "no"}

    return SLMProfileConfig(
        profile=resolved_profile,
        params=params,
        manifest_path=manifest_path,
        artifact_path=artifact_path,
        enforce_sha256=enforce_sha,
        allow_cpu_fallback=True,
        prompt_budget_bytes=prompt_budget,
    )


def load_slm_manifest(manifest_path: Path | None = None) -> SLMArtifactManifest | None:
    """Carga y valida el manifiesto JSON del SLM si existe; devuelve None si aún no se exportó."""
    target = manifest_path or load_slm_config().manifest_path
    if not target.is_file():
        return None
    data = json.loads(target.read_text(encoding="utf-8"))
    return SLMArtifactManifest.model_validate(data)
