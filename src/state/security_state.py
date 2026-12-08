"""Contrato tipado del estado compartido entre agentes (SecurityState)."""

from typing import Literal, TypedDict

ProfileType = Literal["full", "lite"]


class Finding(TypedDict):
    id: str
    agent: str
    category: Literal["red_team", "blue_team", "cloud_sec", "ai_safety", "grc", "privacy"]
    severity: Literal["critical", "high", "medium", "low", "info"]
    title: str
    description: str
    evidence_sanitized: str
    remediation: str
    frameworks: list[str]


class PrivacyContext(TypedDict):
    sanitized_context: str
    contains_sensitive_data: bool
    redaction_log: list[str]


class SecurityState(PrivacyContext):
    session_id: str
    profile: ProfileType
    target_scope: str
    raw_input_summary: str
    retrieved_controls: list[str]
    findings: list[Finding]
    artifacts: dict[str, str]
    errors: list[str]
