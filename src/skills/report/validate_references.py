"""Validación estructural de referencias en el orden de entrada a Report."""

from pydantic import BaseModel, ConfigDict, Field

from src.core import BaseSkill, SkillContext


class FindingReferences(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    identifier: str = Field(repr=False)
    frameworks: tuple[str, ...] = Field(repr=False)


class References(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    findings: tuple[FindingReferences, ...] = Field(repr=False)


class ReferenceValidation(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    total: int
    missing_ids: tuple[int, ...]
    duplicate_ids: tuple[int, ...]
    missing_references: tuple[int, ...]
    duplicate_references: tuple[int, ...]


class ValidateReferences(BaseSkill[References, ReferenceValidation]):
    ID = "report.validate_references"

    def __init__(self):
        super().__init__(self.ID, References, ReferenceValidation)

    def run(self, payload: References, context: SkillContext) -> ReferenceValidation:
        seen = set()
        missing_ids, duplicate_ids = [], []
        missing_refs, duplicate_refs = [], []
        for position, finding in enumerate(payload.findings, 1):
            identifier = finding.identifier.strip()
            if not identifier:
                missing_ids.append(position)
            elif identifier in seen:
                duplicate_ids.append(position)
            else:
                seen.add(identifier)

            # Un mismo control puede respaldar varios hallazgos distintos.
            refs = [" ".join(value.split()).casefold() for value in finding.frameworks]
            if not refs or "" in refs:
                missing_refs.append(position)
            present = [ref for ref in refs if ref]
            if len(present) != len(set(present)):
                duplicate_refs.append(position)
        return ReferenceValidation(
            total=len(payload.findings), missing_ids=tuple(missing_ids), duplicate_ids=tuple(duplicate_ids),
            missing_references=tuple(missing_refs), duplicate_references=tuple(duplicate_refs),
        )
