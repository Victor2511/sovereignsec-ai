"""Carga y valida el perfil de ejecución a partir del entorno y del YAML."""

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal, Self

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.state.security_state import ProfileType

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class RuntimeProfile(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    name: ProfileType
    description: str = Field(min_length=1)
    execution_mode: Literal["parallel_capable", "strict_sequential"]
    max_concurrent_agents: int = Field(ge=1)
    max_context_tokens: int = Field(gt=0)
    rag_top_k: int = Field(gt=0)
    default_ollama_model: str = Field(min_length=1)
    enable_deep_classifiers: bool

    @model_validator(mode="after")
    def validate_execution_mode(self) -> Self:
        if self.execution_mode == "strict_sequential" and self.max_concurrent_agents != 1:
            raise ValueError("La ejecución secuencial requiere un solo agente concurrente.")
        if self.name == "lite" and (
            self.execution_mode != "strict_sequential" or self.enable_deep_classifiers
        ):
            raise ValueError("El perfil lite requiere ejecución secuencial y clasificadores ligeros.")
        return self


def load_environment() -> dict[str, str]:
    """Superpone el entorno del proceso al .env del proyecto."""
    file_values = dotenv_values(PROJECT_ROOT / ".env", interpolate=False, encoding="utf-8-sig")
    return {**{key: value for key, value in file_values.items() if value is not None}, **os.environ}


def load_profile(
    name: ProfileType | None = None,
    *,
    config_path: Path = PROJECT_ROOT / "config" / "profiles.yaml",
    environ: Mapping[str, str] | None = None,
) -> RuntimeProfile:
    settings = load_environment() if environ is None else environ
    selected = name if name is not None else settings.get("PROFILE", "full")
    if selected not in ("full", "lite"):
        raise ValueError("PROFILE debe ser full o lite.")

    config = yaml.safe_load(config_path.read_text(encoding="utf-8-sig"))
    profiles = config.get("profiles") if isinstance(config, dict) else None
    if not isinstance(profiles, dict) or not isinstance(profiles.get(selected), dict):
        raise ValueError(f"Falta el perfil {selected} en profiles.yaml.")

    values = {**profiles[selected], "name": selected}
    profile = RuntimeProfile.model_validate(values)
    override = settings.get(f"OLLAMA_MODEL_{selected.upper()}")
    if override is not None:
        if not override.strip():
            raise ValueError("El modelo Ollama configurado para el perfil está vacío.")
        profile = profile.model_copy(update={"default_ollama_model": override.strip()})
    return profile
