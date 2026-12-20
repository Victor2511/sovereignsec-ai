import json
from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.ai_safety_agent import run_ai_safety
from src.graph.workflow import _initial_state
from src.intelligence.deep_learning import ai_safety as dl
from src.runtime.profile_manager import PROJECT_ROOT, load_profile
from src.services.skill_results import SkillReport, render_skills, skill_report
from src.skills import load_executor
from src.skills.ai_safety.risk_dl import ClassifyDL


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("available", [True, False])
def test_isolated_pilot(tmp_path, monkeypatch, profile, available):
    for name in ("agents.yaml", "skills.yaml"):
        raw = (PROJECT_ROOT / "config" / name).read_text(encoding="utf8")
        (tmp_path / name).write_text(raw.replace("risk_dl: {enabled: false", "risk_dl: {enabled: true"),
                                     encoding="utf8")
    executor = load_executor(tmp_path)
    assert ClassifyDL.ID in executor.allowed("ai_safety", profile)
    assert ClassifyDL.ID not in executor.allowed("report", profile)
    store = Mock()
    store.query_controls.return_value = []
    runtime = AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)
    state = _initial_state("Evaluación", profile)
    state["sanitized_context"] = "Revisión de privacidad contacto@example.test"
    key = "ai_safety_risk_dl"
    state["artifacts"][key] = "obsolete"
    factory = Mock()
    monkeypatch.setattr(dl, "encoder", factory)
    original = run_ai_safety(state, runtime)
    assert key not in original["artifacts"]
    factory.assert_not_called()
    monkeypatch.setattr("src.agents._common.load_executor", lambda: executor)
    model = factory.return_value
    model.tokenizer.encode.return_value.ids = [1]
    model.encode_tokens.return_value = [0.] * 384
    if not available:
        factory.side_effect = RuntimeError("private failure")
    else:
        monkeypatch.setattr(dl, "predict", lambda *_: dl.LABELS[:2])
    pilot = AgentRuntime(profile=runtime.profile, store=store, llm=None)
    result = run_ai_safety(state, pilot)
    assert result["findings"] == original["findings"]
    assert result["artifacts"]["ai_safety_risk_classification"] == original["artifacts"]["ai_safety_risk_classification"]
    output = json.loads(result["artifacts"][key])
    assert output["outcome"] == ("review" if available else "fallback")
    assert "contacto@example.test" not in str(model.mock_calls)
    assert "private failure" not in str(result)
    view = skill_report(result["artifacts"], profile, agent="ai_safety")
    assert SkillReport.model_validate_json(view.model_dump_json()) == view
    assert "Piloto E5" in render_skills(view)
    assert "contacto@example.test" not in view.model_dump_json()

