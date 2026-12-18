"""Implementaciones conocidas por la aplicación, independientes de los permisos."""

from collections.abc import Iterable
from types import MappingProxyType

from src.core import BaseSkill, SkillContractError


class SkillRegistry:
    def __init__(self, skills: Iterable[BaseSkill]) -> None:
        entries = {}
        for skill in skills:
            if not isinstance(skill, BaseSkill):
                raise SkillContractError("Se esperaba una instancia de BaseSkill.")
            if skill.skill_id in entries:
                raise SkillContractError("Identificador de skill duplicado.")
            entries[skill.skill_id] = skill
        self._entries = MappingProxyType(entries)

    @property
    def ids(self) -> frozenset[str]:
        return frozenset(self._entries)

    def resolve(self, skill_id: str) -> BaseSkill:
        try:
            return self._entries[skill_id]
        except KeyError:
            raise SkillContractError("Skill sin implementación registrada.") from None
