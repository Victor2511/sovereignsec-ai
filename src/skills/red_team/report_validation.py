"""Revisión de campos documentales mediante indicadores de presencia."""

from pydantic import BaseModel, ConfigDict

from src.core import BaseSkill, SkillContext


class ReportRow(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    has_reference: bool
    has_owner: bool
    has_evidence: bool


class ReportRows(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    rows: tuple[ReportRow, ...]


class ValidationSummary(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    total: int
    complete: int
    missing_reference: tuple[int, ...]
    missing_owner: tuple[int, ...]
    missing_evidence: tuple[int, ...]


class ReportValidation(BaseSkill[ReportRows, ValidationSummary]):
    ID = "red_team.report_validation"

    def __init__(self):
        super().__init__(self.ID, ReportRows, ValidationSummary)

    def run(self, payload: ReportRows, context: SkillContext) -> ValidationSummary:
        rows = payload.rows
        return ValidationSummary(
            total=len(rows),
            complete=sum(row.has_reference and row.has_owner and row.has_evidence for row in rows),
            missing_reference=tuple(i for i, row in enumerate(rows, 1) if not row.has_reference),
            missing_owner=tuple(i for i, row in enumerate(rows, 1) if not row.has_owner),
            missing_evidence=tuple(i for i, row in enumerate(rows, 1) if not row.has_evidence),
        )
