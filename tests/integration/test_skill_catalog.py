"""Coherencia del registro local, las concesiones y las trazas."""
import json
import subprocess
import sys

import pytest

from src.core import BaseSkill, SkillContext, SkillContractError, SkillRequest
from src.observability import audit_log
from src.observability.metrics import summary
from src.skills import SkillPermissionError, describe_catalog, load_executor
from src.skills import catalog
from src.skills.shared.word_count import Count, Document


class ExampleSkill(BaseSkill[Document, Count]):
    ID = "example.count"

    def __init__(self):
        super().__init__(self.ID, Document, Count)

    def run(self, payload, context):
        return Count(words=len(payload.text.split()))


@pytest.fixture
def audit(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "enabled", lambda: True)
    monkeypatch.setattr(audit_log, "AUDIT", tmp_path / "events.jsonl")
    return audit_log.AUDIT


def request(agent, skill, profile="lite"):
    context = SkillContext(agent_id=agent, profile=profile, skill_id=skill)
    return SkillRequest(context=context, payload=Document(text="contenido reservado"))


def test_inventory_matches_default_permissions_and_cli():
    data = describe_catalog()
    executor = load_executor()
    shared = ["shared.summarize", "shared.word_count"]
    specific = {"grc": "grc.evidence_coverage", "report": "report.validate_references"}
    specific.update({
        "aegis": "aegis.redaction_summary", "ai_safety": "ai_safety.risk_classification",
        "blue_team": "blue_team.evidence_timeline", "cloud_sec": "cloud_sec.control_mapping",
        "red_team": "red_team.report_validation",
    })
    optional = {"ai_safety": ["ai_safety.risk_dl"],
                "red_team": ["red_team.report_quality_dl"],
                "blue_team": ["blue_team.log_anomaly_score"],
                "grc": ["grc.evidence_mapping", "grc.control_gap_semantic"],
                "report": ["report.semantic_consistency", "report.citation_grounding"]}
    assert data["registered"] == sorted(data["skills"]) == sorted(
        [*specific.values(), *shared, *(item for items in optional.values() for item in items)])
    assert len(data["agents"]) == 7
    assert data["grant_count"] == 22
    for name, agent in data["agents"].items():
        expected = [specific[name], *shared] if name in ("grc", "report") else [specific[name]]
        assert agent["assigned"] == sorted(expected + optional.get(name, []))
        for profile in ("lite", "full"):
            assert agent["effective"][profile] == sorted(executor.allowed(name, profile)) == expected
    output = subprocess.check_output([sys.executable, "-m", "src.skills"])
    assert json.loads(output) == data


def test_disabled_and_absent_agents_have_no_effective_grants(tmp_path):
    (tmp_path / "skills.yaml").write_text(
        "skills: {shared.word_count: {enabled: true, profiles: [lite]}}")
    (tmp_path / "agents.yaml").write_text(
        "agents: {report: {enabled: false, skills: [shared.word_count]}}")
    data = describe_catalog(tmp_path)
    assert data["grant_count"] == 0
    assert "shared.summarize" in data["registered"] and "shared.summarize" not in data["skills"]
    assert not data["agents"]["grc"]["configured"]
    assert data["agents"]["report"] == {
        "configured": True, "enabled": False, "assigned": ["shared.word_count"],
        "effective": {"lite": [], "full": []},
    }


def test_future_implementation_preserves_identity_and_denials(tmp_path, monkeypatch, audit):
    monkeypatch.setattr(catalog, "IMPLEMENTATIONS", (*catalog.IMPLEMENTATIONS, ExampleSkill))
    (tmp_path / "skills.yaml").write_text(
        "skills: {example.count: {enabled: true, profiles: [lite]}}")
    (tmp_path / "agents.yaml").write_text(
        "agents: {aegis: {enabled: true, skills: [example.count]}}")
    executor = load_executor(tmp_path)
    assert describe_catalog(tmp_path)["grant_count"] == 1
    msg = request("aegis", ExampleSkill.ID)
    assert executor.execute(msg, agent_id="aegis", profile="lite").output.words == 2
    with pytest.raises(SkillPermissionError):
        executor.execute(request("aegis", ExampleSkill.ID, "full"), agent_id="aegis", profile="full")
    assert "reservado" not in audit.read_text()
    assert {(r["agent"], r["operation"], r["profile"], next(iter(r["statuses"])))
            for r in summary()["groups"]} == {
        ("aegis", "example.count", "lite", "ok"), ("aegis", "example.count", "full", "denied"),
    }


@pytest.mark.parametrize("agent", catalog.AGENTS)
def test_denied_unknown_skill_keeps_only_trusted_identity(audit, agent):
    with pytest.raises(SkillPermissionError):
        load_executor().execute(request(agent, "private.name"), agent_id=agent, profile="lite")
    row = json.loads(audit.read_text())
    assert (row["agent"], row["operation"], row["status"]) == (agent, "unknown_skill", "denied")
    assert "private" not in audit.read_text()


def test_untrusted_caller_and_forged_records_are_not_exposed(audit):
    with pytest.raises(SkillPermissionError):
        load_executor().execute(request("grc", "shared.word_count"), agent_id="private", profile="lite")
    event = json.loads(audit.read_text())
    assert event["agent"] == "other" and event["status"] == "denied"
    with audit.open("a") as stream:
        stream.write(json.dumps(dict(event, agent="private")) + "\n")
        stream.write(json.dumps(dict(event, operation="private.name")) + "\n")
    report = summary()
    assert report["invalid_lines"] == 2
    assert "private" not in str(report)


def test_inconsistent_implementation_rejected(monkeypatch):
    class WrongId(ExampleSkill):
        def __init__(self):
            BaseSkill.__init__(self, "another.name", Document, Count)

    monkeypatch.setattr(catalog, "IMPLEMENTATIONS", (WrongId,))
    with pytest.raises(SkillContractError):
        load_executor()
