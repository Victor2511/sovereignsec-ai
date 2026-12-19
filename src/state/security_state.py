"""Contrato tipado del estado compartido entre agentes (SecurityState)."""

from typing import Literal, TypedDict

ProfileType = Literal["full", "lite"]
FindingCategory = Literal["red_team", "blue_team", "cloud_sec", "ai_safety", "grc", "privacy"]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]


class Finding(TypedDict):
    id: str
    agent: str
    category: FindingCategory
    severity: FindingSeverity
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


def merge_findings(previous: list[Finding], incoming: list[Finding]) -> list[Finding]:
    """Ignora copias heredadas, conservando colisiones y repeticiones de un mismo lote."""
    by_id: dict[str, list[Finding]] = {}
    for row in previous:
        by_id.setdefault(row["id"], []).append(row)
    return [*previous, *(row for row in incoming if row not in by_id.get(row["id"], []))]
