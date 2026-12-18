"""Permisos efectivos calculados al cargar los dos documentos de configuración."""

from dataclasses import dataclass

from src.state.security_state import ProfileType


class SkillPermissionError(PermissionError):
    """El agente no puede usar la capacidad con el perfil actual."""


@dataclass(frozen=True)
class SkillPermissions:
    grants: frozenset[tuple[str, ProfileType, str]]

    def allowed(self, agent_id: str, profile: ProfileType) -> frozenset[str]:
        return frozenset(
            skill for agent, mode, skill in self.grants if agent == agent_id and mode == profile
        )

    def require(self, agent_id: str, profile: ProfileType, skill_id: str) -> None:
        if (agent_id, profile, skill_id) not in self.grants:
            raise SkillPermissionError("Skill no autorizada para este agente y perfil.")
