from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.grc_agent import run_grc
from src.agents.report_agent import run_report
from src.graph.workflow import _initial_state
from src.runtime.profile_manager import PROJECT_ROOT, load_profile
from src.services.skill_results import SkillReport, render_skills, skill_report
from src.skills import load_executor, semantic


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_optional_semantics_across_agents(tmp_path, monkeypatch, profile):
    for filename in ("agents.yaml", "skills.yaml"):
        text = (PROJECT_ROOT / "config" / filename).read_text(encoding="utf8")
        (tmp_path / filename).write_text(text.replace("enabled: false", "enabled: true"), encoding="utf8")
    executor = load_executor(tmp_path)
    monkeypatch.setattr("src.agents._common.load_executor", lambda: executor)
    model = Mock()
    model.encode.return_value = [1., 0.]
    monkeypatch.setattr(semantic, "_model", lambda path: model)
    store = Mock()
    store.query_controls.return_value = ["ISO A.8.13 | Copia de seguridad"]
    llm = Mock()
    llm.generate.return_value = "Copia A.8.13 de user@example.test. Verificar A.99.99."
    runtime = AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=llm)
    state = _initial_state("Actas", profile)
    state["findings"] = [dict(id="id", agent="blue_team", category="test", severity="high",
                              title="Copia", description="Control", evidence_sanitized="Copia user@example.test",
                              remediation="Revisar", frameworks=["A.8.13"])]
    grc = run_grc(state, runtime, generate_report=False)
    updated = run_report(grc, runtime)
    artifacts = updated["artifacts"]
    assert "código no recuperado" in artifacts["final_report_md"]
    assert all("user@example.test" not in call.args[0] for call in model.encode.call_args_list)
    view = skill_report(artifacts, profile)
    assert SkillReport.model_validate_json(view.model_dump_json()) == view
    for task in semantic.SEMANTIC:
        assert task.ID in render_skills(view)
        assert "Copia" not in artifacts[task.ID.replace(".", "_")]
    assert updated["findings"] == grc["findings"]
    assert "report.citation_grounding" not in executor.allowed("grc", profile)
    monkeypatch.setattr("src.agents._common.load_executor", load_executor)
    plain = AgentRuntime(profile=runtime.profile, store=store, llm=llm)
    rerun = run_report(run_grc(updated, plain, generate_report=False), plain)
    assert "Revisión semántica" not in rerun["artifacts"]["final_report_md"]
