import json
from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.blue_team_agent import run_blue_team
from src.graph.workflow import _initial_state
from src.intelligence.deep_learning import blue_anomaly as ae
from src.runtime.profile_manager import PROJECT_ROOT, load_profile
from src.services.skill_results import SkillReport, render_skills, skill_report
from src.skills import load_executor
from src.skills.blue_team.log_anomaly import LogAnomaly


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("available", [True, False])
def test_optional_anomaly_result(tmp_path, monkeypatch, profile, available):
    for name in ("agents.yaml", "skills.yaml"):
        text = (PROJECT_ROOT / "config" / name).read_text(encoding="utf8")
        text = text.replace("log_anomaly_score: {enabled: false", "log_anomaly_score: {enabled: true")
        (tmp_path / name).write_text(text, encoding="utf8")
    executor = load_executor(tmp_path)
    assert LogAnomaly.ID in executor.allowed("blue_team", profile)
    assert LogAnomaly.ID not in executor.allowed("report", profile)
    store = Mock()
    store.query_controls.return_value = []
    settings = load_profile(profile, environ={})
    logs = "login failed src_ip=192.0.2.15 user=persona@example.test\n" * 20
    key = "blue_team_log_anomaly_score"
    state = _initial_state("Registros", profile)
    state["artifacts"][key] = "old"
    default = run_blue_team(state, AgentRuntime(profile=settings, store=store, llm=None), logs=logs)
    assert key not in default["artifacts"]
    monkeypatch.setattr("src.agents._common.load_executor", lambda: executor)
    if not available:
        monkeypatch.setattr(ae, "weights", Mock(side_effect=OSError("private failure")))
    result = run_blue_team(state, AgentRuntime(profile=settings, store=store, llm=None), logs=logs)
    assert result["findings"] == default["findings"]
    assert {k: v for k, v in result["artifacts"].items() if k != key} == default["artifacts"]
    assert json.loads(result["artifacts"][key])["unavailable"] != available
    view = skill_report(result["artifacts"], profile, agent="blue_team")
    assert SkillReport.model_validate_json(view.model_dump_json()) == view
    assert "192.0.2.15" not in view.model_dump_json() and "persona@" not in view.model_dump_json()
    assert "private failure" not in str(result)
    assert ("Ventanas para revisar" if available else "no disponible") in render_skills(view)

