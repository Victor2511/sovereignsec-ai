from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.red_team_agent import run_red_team
from src.graph.workflow import _initial_state
from src.intelligence.embeddings import e5
from src.runtime.profile_manager import PROJECT_ROOT, load_profile
from src.services.skill_results import SkillReport, render_skills, skill_report
from src.skills import load_executor
from src.skills.red_team.report_quality import ReportQuality


@pytest.mark.parametrize("profile", ["lite", "full"])
@pytest.mark.parametrize("available", [True, False])
def test_optional_report_quality(tmp_path, monkeypatch, profile, available):
    for name in ("agents.yaml", "skills.yaml"):
        text = (PROJECT_ROOT / "config" / name).read_text(encoding="utf8")
        text = text.replace("report_quality_dl: {enabled: false", "report_quality_dl: {enabled: true")
        (tmp_path / name).write_text(text, encoding="utf8")
    executor = load_executor(tmp_path)
    assert ReportQuality.ID in executor.allowed("red_team", profile)
    assert ReportQuality.ID not in executor.allowed("report", profile)
    store = Mock()
    store.query_controls.return_value = []
    settings = load_profile(profile, environ={})
    state = _initial_state("Informe", profile)
    key = "red_team_report_quality_dl"
    state["artifacts"][key] = "old"
    rows = [dict(id=str(i), agent="red_team", category="red_team", title="Documento", severity="info",
                 description="privado", evidence_sanitized="privado", frameworks=[],
                 remediation=text) for i, text in enumerate(
                     ["Revisar persona@example.org", "x" * 1025] + [""] * 31)]
    monkeypatch.setattr("src.agents.red_team_agent.review_http_snapshot", lambda *a, **kw: rows)
    model = Mock()
    model.tokenizer.encode.return_value.ids = range(4)
    model.encode_tokens.return_value = [0.] * 384
    if not available:
        model.encode_tokens.side_effect = ImportError("privado")
    monkeypatch.setattr(e5, "local_encoder", lambda: model)
    default = run_red_team(state, AgentRuntime(profile=settings, store=store, llm=None))
    assert key not in default["artifacts"]
    model.encode_tokens.assert_not_called()
    monkeypatch.setattr("src.agents._common.load_executor", lambda: executor)
    result = run_red_team(state, AgentRuntime(profile=settings, store=store, llm=None))
    assert result["findings"] == default["findings"]
    assert {k: v for k, v in result["artifacts"].items() if k != key} == default["artifacts"]
    model.encode_tokens.assert_called_once()
    model.tokenizer.encode.assert_called_once()
    assert "persona@" not in str(model.tokenizer.encode.call_args) and "privado" not in str(model.tokenizer.encode.call_args)
    view = skill_report(result["artifacts"], profile, agent="red_team")
    assert SkillReport.model_validate_json(view.model_dump_json()) == view
    assert "privado" not in view.model_dump_json() and "persona@" not in view.model_dump_json()
    summary = render_skills(view)
    assert "Omitidas 1" in summary and "Excede límite en filas 2." in summary
    assert ("Modelo no disponible" in summary) != available
