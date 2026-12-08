"""Construcción y redacción de la evidencia de un hallazgo."""

from dataclasses import dataclass

from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import Finding, FindingCategory, FindingSeverity


@dataclass(frozen=True)
class FindingRule:
    id: str
    severity: FindingSeverity
    title: str
    description: str
    remediation: str
    frameworks: tuple[str, ...]

    def finding(
        self, *, agent: str, category: FindingCategory, evidence: str, aegisdoc: AegisDoc
    ) -> Finding:
        return {
            "id": self.id,
            "agent": agent,
            "category": category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence_sanitized": aegisdoc.sanitize(evidence).sanitized_context,
            "remediation": self.remediation,
            "frameworks": list(self.frameworks),
        }
