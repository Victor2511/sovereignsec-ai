"""Catálogo documental de fase 2. La carga es explícita."""

from .executor import SkillExecutor
from .loader import SkillConfigError, load_executor
from .permissions import SkillPermissionError
from .registry import SkillRegistry

__all__ = ["SkillConfigError", "SkillExecutor", "SkillPermissionError", "SkillRegistry", "load_executor"]
