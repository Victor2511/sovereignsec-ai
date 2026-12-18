"""Contratos de las comprobaciones documentales de Report y GRC."""

import pytest
from pydantic import ValidationError

from src.core import SkillContext, SkillRequest
from src.skills import SkillPermissionError, load_executor
from src.skills.grc.evidence_coverage import EvidenceCoverage, EvidenceLink, EvidenceLinks
from src.skills.report.validate_references import FindingReferences, References, ValidateReferences


def execute(agent, profile, name, payload):
    context = SkillContext(agent_id=agent, profile=profile, skill_id=name)
    request = SkillRequest(context=context, payload=payload)
    return load_executor().execute(request, agent_id=agent, profile=profile).output


def test_reference_positions_and_shared_controls():
    rows = (("A", ("C1",)), ("B", ("C1",)), (" A ", ("C 2", " c  2 ")), (" ", ()), ("D", ("", "C3")))
    payload = References(findings=tuple(FindingReferences(identifier=i, frameworks=f) for i, f in rows))
    result = execute("report", "lite", ValidateReferences.ID, payload)
    assert result.model_dump() == {
        "total": 5, "missing_ids": (4,), "duplicate_ids": (3,),
        "missing_references": (4, 5), "duplicate_references": (3,),
    }


def test_coverage_aggregates_distinct_references_in_order():
    payload = EvidenceLinks(findings=(
        EvidenceLink(frameworks=(" C  1 ", "C2", "c2"), has_evidence=False),
        EvidenceLink(frameworks=("c 1",), has_evidence=True),
        EvidenceLink(frameworks=("C3",), has_evidence=False),
        EvidenceLink(frameworks=(" ",), has_evidence=True),
    ))
    result = execute("grc", "full", EvidenceCoverage.ID, payload)
    assert result.model_dump() == {"total": 3, "covered": 1, "missing": ("C2", "C3"), "unmapped": (4,)}


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("agent,skill,payload", [
    ("grc", ValidateReferences.ID, References(findings=())),
    ("report", EvidenceCoverage.ID, EvidenceLinks(findings=())),
])
def test_cross_agent_denial(agent, skill, payload, profile):
    with pytest.raises(SkillPermissionError):
        execute(agent, profile, skill, payload)


def test_typed_inputs_exclude_evidence_content():
    with pytest.raises(ValidationError):
        EvidenceLink(frameworks=("C1",), has_evidence="true")
    with pytest.raises(ValidationError):
        FindingReferences(identifier="A", frameworks=(), evidence="privado")
