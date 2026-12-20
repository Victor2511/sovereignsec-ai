"""Punto de entrada para llamadas procedentes de la aplicación."""

from dataclasses import dataclass

from src.core import SkillRequest, SkillResult
from src.state.security_state import ProfileType

from .catalog import known_skill
from .permissions import SkillPermissionError, SkillPermissions
from .registry import SkillRegistry


@dataclass(frozen=True)
class SkillExecutor:
    _registry: SkillRegistry
    _permissions: SkillPermissions

    def allowed(self, agent_id: str, profile: ProfileType) -> frozenset[str]:
        return self._permissions.allowed(agent_id, profile)

    def execute(self, request: SkillRequest, *, agent_id: str, profile: ProfileType) -> SkillResult:
        """El llamador toma agente y perfil del runtime, nunca del documento recibido."""
        # Evita cargar la instrumentación al consultar solamente el catálogo.
        from src.observability.tracing import observe

        context = request.context
        operation = context.skill_id if known_skill(context.skill_id) else "unknown_skill"
        with observe(operation, profile, agent_id, denied=SkillPermissionError) as outcome:
            if (agent_id, profile) != (context.agent_id, context.profile):
                raise SkillPermissionError("El contexto no coincide con el llamador.")
            self._permissions.require(agent_id, profile, context.skill_id)
            result = self._registry.resolve(context.skill_id).execute(request)
            outcome.record_model(result.output)
            return result
