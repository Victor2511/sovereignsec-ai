"""Convenciones de nombres independientes del catálogo de capacidades."""

IDENTIFIER = r"[a-z][a-z0-9_]{0,63}"
AGENT_ID_PATTERN = rf"^{IDENTIFIER}$"
SKILL_ID_PATTERN = rf"^{IDENTIFIER}\.{IDENTIFIER}$"
