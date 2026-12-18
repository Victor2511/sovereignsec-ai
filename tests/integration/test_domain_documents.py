"""Pruebas documentales con registros sintéticos y hallazgos ya emitidos."""

from copy import deepcopy
import json
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from src.agents import _domain_documents as documents
from src.agents._common import AgentRuntime
from src.agents.blue_team_agent import run_blue_team
from src.agents.cloud_sec_agent import run_cloud_sec
from src.agents.red_team_agent import run_red_team
from src.core import SkillContext, SkillRequest
from src.graph.workflow import _initial_state
from src.observability import audit_log
from src.runtime.profile_manager import load_profile
from src.skills import SkillExecutor, SkillPermissionError, load_executor
from src.skills.blue_team.evidence_timeline import EvidenceDates, EvidenceTimeline
from src.skills.cloud_sec.control_mapping import CloudReferences, ControlMapping
from src.skills.red_team.report_validation import ReportRows, ReportValidation

BLUE = "blue_team_evidence_timeline"
CLOUD = "cloud_sec_control_mapping"
RED = "red_team_report_validation"


def runtime(profile="lite"):
    store = Mock()
    store.query_controls.return_value = []
    return AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)


def finding(identifier, agent):
    return dict(id=identifier, category=agent, agent=agent, title="Documento", severity="info",
                description="reservado", evidence_sanitized="reservado",
                remediation="Revisar", frameworks=["Referencia"])


def test_timeline_preserves_positions_ties_and_invalid_dates():
    data = [
        {"timestamp": "2026-06-01T08:00:00-04:00"}, {"ts": "2026-06-01T11:59:00Z"},
        {"date": "2026-06-01T12:00:00Z"}, {}, {"time": "reservado"},
        {"datetime": "2026-06-01T10:00:00"}, {"@timestamp": "2026-02-30T12:00:00Z"},
    ]
    artifacts = {}
    documents.timeline(runtime(), json.dumps(data), artifacts)
    assert json.loads(artifacts[BLUE]) == {
        "total": 7, "ordered": [[2, "2026-06-01T11:59:00Z"], [1, "2026-06-01T12:00:00Z"],
                               [3, "2026-06-01T12:00:00Z"]],
        "missing": [4], "invalid": [5, 7], "no_timezone": [6], "truncated": False,
    }


@pytest.mark.parametrize("source", [
    "2026-01-01T00:00:00Z reservado\nsin fecha",
    '{"timestamp":"2026-01-01T00:00:00Z"}\n{}',
    "timestamp,detail\n2026-01-01T00:00:00Z,reservado\n,reservado",
    "#fields\tts\tdetail\n1767225600\treservado\n-\treservado",
])
def test_formats_and_truncation(source, monkeypatch):
    artifacts = {}
    documents.timeline(runtime(), source, artifacts)
    result = json.loads(artifacts[BLUE])
    assert result["ordered"] == [[1, "2026-01-01T00:00:00Z"]]
    assert result["missing"] == [2]
    monkeypatch.setattr(documents, "MAX_DATES", 1)
    documents.timeline(runtime(), source, artifacts)
    result = json.loads(artifacts[BLUE])
    assert result["total"] == 1 and result["truncated"] is True


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_agents_use_current_document_only_and_minimal_payloads(profile, monkeypatch, tmp_path):
    monkeypatch.setattr(audit_log, "enabled", lambda: True)
    monkeypatch.setattr(audit_log, "AUDIT", tmp_path / "events.jsonl")
    received = []
    original = SkillExecutor.execute

    def capture(self, request, **kwargs):
        received.append(request.payload.model_dump_json())
        return original(self, request, **kwargs)

    monkeypatch.setattr(SkillExecutor, "execute", capture)
    state = _initial_state("Caso", profile)
    state["findings"] = [finding("anterior", "grc")]
    before = deepcopy(state)
    agent = runtime(profile)
    blue = run_blue_team(state, agent, logs="2026-01-01T00:00:00Z reservado")
    assert json.loads(blue["artifacts"][BLUE])["total"] == 1
    cloud_rows = [finding("iac-root", "cloud_sec"), finding("reservado", "cloud_sec")]
    monkeypatch.setattr("src.agents.cloud_sec_agent.scan_iac", lambda *a, **kw: cloud_rows)
    cloud = run_cloud_sec(state, agent)
    links = json.loads(cloud["artifacts"][CLOUD])
    assert links == {"total": 2, "mappings": [[1, ["ISO/IEC 27001:2022 A.5.15", "NIST CSF 2.0 PR.AA-01"]]],
                     "unmapped": [2]}
    rows = [finding("doc1", "red_team"), finding("doc2", "red_team")]
    rows[0]["owner"] = "reservado"
    rows[1].update(frameworks=[" "], evidence_sanitized="")
    monkeypatch.setattr("src.agents.red_team_agent.review_http_snapshot", lambda *a, **kw: rows)
    result = run_red_team(state, agent)
    assert json.loads(result["artifacts"][RED]) == {
        "total": 2, "complete": 1, "missing_owner": [2], "missing_evidence": [2], "missing_reference": [2],
    }
    assert before == state
    log = audit_log.AUDIT.read_text()
    assert len(received) == 3 and "reservado" not in str((received, log))
    events = [json.loads(line) for line in log.splitlines()]
    assert len(events) == 6
    for skill in (EvidenceTimeline.ID, ControlMapping.ID, ReportValidation.ID):
        group = [row for row in events if row["agent"] == skill.split(".")[0]]
        assert {row["operation"] for row in group} == {"agent", skill}
        assert len({row["trace_id"] for row in group}) == 1


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("skill,caller", [
    (EvidenceTimeline.ID, "red_team"), (ControlMapping.ID, "blue_team"), (ReportValidation.ID, "cloud_sec"),
])
def test_cross_agent_denied_before_payload_validation(profile, skill, caller):
    context = SkillContext(agent_id=caller, profile=profile, skill_id=skill)
    with pytest.raises(SkillPermissionError):
        load_executor().execute(SkillRequest(context=context, payload=None), agent_id=caller, profile=profile)


def test_empty_and_revoked_permissions(tmp_path, monkeypatch):
    artifacts = {}
    agent = runtime()
    documents.timeline(agent, "", artifacts)
    documents.map_controls(agent, [], artifacts)
    documents.validate_report(agent, [], artifacts)
    assert all(json.loads(artifacts[key])["total"] == 0 for key in (BLUE, CLOUD, RED))
    (tmp_path / "skills.yaml").write_text("skills: {}")
    (tmp_path / "agents.yaml").write_text("agents: {}")
    monkeypatch.setattr("src.agents._common.load_executor", lambda: load_executor(tmp_path))
    agent = runtime()
    monkeypatch.setattr(documents, "_dates", lambda _: pytest.fail("Lectura sin permiso"))
    documents.timeline(agent, "reservado", artifacts)
    documents.map_controls(agent, [], artifacts)
    documents.validate_report(agent, [], artifacts)
    assert artifacts == {}


def test_contracts_reject_document_content():
    with pytest.raises(ValidationError):
        EvidenceDates(dates=("reservado",))
    with pytest.raises(ValidationError):
        CloudReferences(rules=("reservado",))
    with pytest.raises(ValidationError):
        ReportRows(rows=(), owner="reservado")
