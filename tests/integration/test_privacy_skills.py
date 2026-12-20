"""Datos sintéticos locales. Las skills nunca necesitan leer un documento."""

from copy import deepcopy
import json
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from src.agents import aegis_agent
from src.agents._common import AgentRuntime
from src.agents.aegis_agent import run_aegis_agent
from src.agents.ai_safety_agent import run_ai_safety
from src.core import SkillContext, SkillRequest
from src.graph.workflow import _initial_state
from src.observability import audit_log
from src.runtime.profile_manager import load_profile
from src.skills import SkillExecutor, SkillPermissionError, load_executor
from src.skills.aegis.redaction_summary import RedactionCounts, SummarizeRedactions
from src.skills.ai_safety.risk_classification import ClassifyRisks, RiskSignals
from src.ui.privacy_summary import redaction_caption, risk_caption


def runtime(profile):
    store = Mock()
    store.query_controls.return_value = []
    return AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_private_values_excluded_from_payloads_findings_cache_and_audit(profile, tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "enabled", lambda: True)
    monkeypatch.setattr(audit_log, "AUDIT", tmp_path / "audit.jsonl")
    monkeypatch.setattr(aegis_agent, "_DECISION_CACHE", {})
    received = []
    original = SkillExecutor.execute

    def capture(self, request, **kwargs):
        received.append(request.payload.model_dump_json())
        return original(self, request, **kwargs)

    monkeypatch.setattr(SkillExecutor, "execute", capture)
    agent = runtime(profile)
    state = _initial_state("Prueba", profile)
    state["redaction_log"] = ["email: 1"]
    before = deepcopy(state)
    text = "Alba Montes, Alba Montes. reservado@example.test"
    result = run_aegis_agent(state, agent, raw_text=text)
    assert state == before
    summary = result["artifacts"]["aegis_redaction_summary"]
    assert json.loads(summary) == {"total": 3, "by_category": {"email": 1, "person_name": 2}}
    assert "nombre (2)" in redaction_caption(summary)
    final = run_ai_safety(result, agent)
    risk = final["artifacts"]["ai_safety_risk_classification"]
    assert json.loads(risk) == {
        "total": 1, "by_risk": {"sensitive_disclosure": 1},
        "highest_severity": "high", "by_severity": {"high": 1},
    }
    assert "exposición de información" in risk_caption(risk)
    log = audit_log.AUDIT.read_text()
    for secret in ("Alba", "Montes", "reservado@example.test"):
        assert secret not in str((received, final, log, aegis_agent._DECISION_CACHE))
    assert len(received) == 2
    events = [json.loads(line) for line in log.splitlines()]
    assert len(events) == 4
    for name, skill in [("aegis", SummarizeRedactions.ID), ("ai_safety", ClassifyRisks.ID)]:
        group = [event for event in events if event["agent"] == name]
        assert {event["operation"] for event in group} == {skill, "agent"}
        assert len({event["trace_id"] for event in group}) == 1


def test_empty_current_run_ignores_old_artifacts_and_findings():
    agent = runtime("lite")
    state = _initial_state("Caso", "lite")
    state["artifacts"] = {"aegis_redaction_summary": "old", "ai_safety_risk_classification": "old"}
    state["findings"] = [{"id": "previous"}]
    result = run_ai_safety(run_aegis_agent(state, agent), agent)
    assert json.loads(result["artifacts"]["aegis_redaction_summary"]) == {"total": 0, "by_category": {}}
    assert json.loads(result["artifacts"]["ai_safety_risk_classification"]) == {
        "total": 0, "highest_severity": None, "by_risk": {}, "by_severity": {},
    }


def test_revoked_permissions_clear_stale_results(tmp_path, monkeypatch):
    (tmp_path / "skills.yaml").write_text("skills: {}")
    (tmp_path / "agents.yaml").write_text("agents: {}")
    monkeypatch.setattr("src.agents._common.load_executor", lambda: load_executor(tmp_path))
    monkeypatch.setattr(SkillExecutor, "execute", lambda *a, **kw: pytest.fail("No autorizado"))
    state = _initial_state("Caso", "full")
    state["artifacts"] = {"aegis_redaction_summary": "old", "ai_safety_risk_classification": "old"}
    agent = runtime("full")
    result = run_ai_safety(run_aegis_agent(state, agent, raw_text="a@example.test"), agent)
    assert set(result["artifacts"]) == {"aegis_agent"}
    assert result["contains_sensitive_data"]


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("caller,skill,payload", [
    ("aegis", ClassifyRisks.ID, RiskSignals(signals=())),
    ("ai_safety", SummarizeRedactions.ID, RedactionCounts(counts=())),
])
def test_cross_agent_denial(profile, caller, skill, payload):
    context = SkillContext(agent_id=caller, profile=profile, skill_id=skill)
    with pytest.raises(SkillPermissionError):
        load_executor().execute(SkillRequest(context=context, payload=payload), agent_id=caller, profile=profile)


def test_summary_combines_categories_and_rejects_raw_input():
    counts = RedactionCounts(counts=(("address", 1), ("address", 2), ("ipv6_internal", 1)))
    result = SummarizeRedactions().run(counts, SkillContext(
        agent_id="aegis", profile="full", skill_id=SummarizeRedactions.ID))
    assert result.by_category == {"address": 3, "ipv6_internal": 1}
    assert result.total == 4
    for pair in (("private", 1), ("email", -1), ("phone", True)):
        with pytest.raises(ValidationError):
            RedactionCounts(counts=(pair,))


def test_taxonomy_and_highest_severity():
    signals = RiskSignals(signals=(
        ("ais-instruction-override", "high"), ("ais-jailbreak-pattern", "medium"),
        ("ais-data-llm-poisoning", "high"), ("ais-sensitive-context", "high"),
    ))
    result = ClassifyRisks().run(signals, SkillContext(
        agent_id="ai_safety", profile="lite", skill_id=ClassifyRisks.ID))
    assert result.total == 4 and result.highest_severity == "high"
    assert result.by_severity == {"medium": 1, "high": 3}
    assert result.by_risk == {
        "instruction_integrity": 1, "control_evasion": 1, "data_integrity": 1, "sensitive_disclosure": 1,
    }
    with pytest.raises(ValidationError):
        RiskSignals(signals=(("private", "high"),))


@pytest.mark.parametrize("value", [None, "invalid", '{"private": 1}'])
def test_legacy_or_invalid_artifacts_are_not_displayed(value):
    assert not redaction_caption(value)
    assert not risk_caption(value)
