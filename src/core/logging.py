"""Metadatos para registros de aplicación sin configurar el logger global."""

from .contracts import SkillContext


def skill_log_fields(context: SkillContext) -> dict[str, str]:
    """Lista explícita para excluir el contenido incluso si se amplía el contexto."""
    return {
        "agent_id": context.agent_id,
        "skill_id": context.skill_id,
        "profile": context.profile,
    }
