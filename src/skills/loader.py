"""Carga explícita de YAML local. No se resuelven rutas de módulos desde YAML."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.core import SkillContractError
from src.core.contracts import SkillId
from src.state.security_state import ProfileType

from .executor import SkillExecutor
from .permissions import SkillPermissions
from .registry import SkillRegistry
from .shared.summarize import Summarize
from .shared.word_count import WordCount

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"
AgentId = Literal["aegis", "ai_safety", "blue_team", "cloud_sec", "grc", "red_team", "report"]


class SkillConfigError(ValueError):
    """Configuración inválida. No se entrega un ejecutor parcial."""


class _UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise SkillConfigError("Clave YAML duplicada.")
        return mapping


class _Config(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class _Skill(_Config):
    enabled: bool
    profiles: list[ProfileType] = Field(min_length=1)


class _Agent(_Config):
    enabled: bool
    skills: list[SkillId]


class _Catalog(_Config):
    skills: dict[SkillId, _Skill]


class _Assignments(_Config):
    agents: dict[AgentId, _Agent]


def _read(path: Path):
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise SkillConfigError(f"No se pudo leer {path.name}.") from exc


def load_executor(config_dir: Path = CONFIG_DIR) -> SkillExecutor:
    """Construye una instantánea completa o falla antes de publicar permisos."""
    registry = SkillRegistry([WordCount(), Summarize()])
    try:
        catalog = _Catalog.model_validate(_read(config_dir / "skills.yaml")).skills
        agents = _Assignments.model_validate(_read(config_dir / "agents.yaml")).agents
    except ValidationError as exc:
        raise SkillConfigError(f"Configuración de skills o agentes inválida: {exc}") from exc

    for name, skill in catalog.items():
        try:
            registry.resolve(name)
        except SkillContractError as exc:
            raise SkillConfigError(f"Skill sin implementación: {name}.") from exc
        if len(set(skill.profiles)) != len(skill.profiles):
            raise SkillConfigError(f"Perfil duplicado en {name}.")

    grants = set()
    for agent_id, agent in agents.items():
        if len(set(agent.skills)) != len(agent.skills):
            raise SkillConfigError(f"Asignación duplicada en {agent_id}.")
        for name in agent.skills:
            if name not in catalog:
                raise SkillConfigError(f"Skill ausente del catálogo: {name}.")
            skill = catalog[name]
            if agent.enabled and skill.enabled:
                grants.update((agent_id, profile, name) for profile in skill.profiles)
    return SkillExecutor(registry, SkillPermissions(frozenset(grants)))
