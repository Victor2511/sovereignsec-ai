"""Presencia de evidencia por referencia explícita, sin interpretar su contenido."""

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill, SkillContext


class EvidenceLink(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    frameworks: tuple[str, ...] = Field(repr=False)
    has_evidence: bool


class EvidenceLinks(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    findings: tuple[EvidenceLink, ...] = Field(repr=False)


class Coverage(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    total: int
    covered: int
    missing: tuple[str, ...] = Field(repr=False)
    unmapped: tuple[int, ...]


class EvidenceCoverage(BaseSkill[EvidenceLinks, Coverage]):
    ID = "grc.evidence_coverage"

    def __init__(self):
        super().__init__(self.ID, EvidenceLinks, Coverage)

    def run(self, payload: EvidenceLinks, context: SkillContext) -> Coverage:
        labels = {}
        covered = set()
        unmapped = []
        for position, finding in enumerate(payload.findings, 1):
            refs = [" ".join(value.split()) for value in finding.frameworks if value.strip()]
            if not refs:
                unmapped.append(position)
            for ref in refs:
                key = ref.casefold()
                labels.setdefault(key, ref)
                if finding.has_evidence:
                    covered.add(key)
        return Coverage(
            total=len(labels), covered=len(covered), unmapped=tuple(unmapped),
            missing=tuple(label for key, label in labels.items() if key not in covered),
        )
