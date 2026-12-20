"""Catálogo local de skills. La carga de permisos es explícita."""

from .executor import SkillExecutor
from .loader import SkillConfigError, describe_catalog, load_executor
from .permissions import SkillPermissionError
from .registry import SkillRegistry

__all__ = [
    "SkillConfigError", "SkillExecutor", "SkillPermissionError", "SkillRegistry",
    "describe_catalog", "load_executor",
]
