"""Integración documental de GRC y Report con datos sintéticos, sin proveedores."""

from copy import deepcopy
from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.grc_agent import run_grc
from src.agents.report_agent import run_report
from src.graph.workflow import _initial_state
from src.runtime.profile_manager import load_profile
from src.skills import SkillConfigError, SkillExecutor, load_executor
from src.state.security_state import Finding


def runtime_for(profile):
    store = Mock()
    store.query_controls.return_value = []
    return AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)


def finding(title, severity="high"):
    return Finding(
        id=severity, agent="grc", category="grc", severity=severity, title=title,
        description="Texto reservado", evidence_sanitized="Evidencia reservada",
        remediation="Actualizar documento", frameworks=[],
    )


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_grc_then_report_reuse_catalog_without_inference(profile, monkeypatch):
    load = Mock(wraps=load_executor)
    monkeypatch.setattr("src.agents._common.load_executor", load)
    runtime = runtime_for(profile)
    state = _initial_state("Documentos", profile)
    state["findings"] = [
        finding("Último aviso", "low"), finding("Revisión anual", "high"),
        finding("Registro pendiente", "critical"),
    ]
    before = deepcopy(state)
    grc = run_grc(state, runtime, generate_report=False)
    assert state == before
    assert "final_report_md" not in grc["artifacts"]
    result = run_report(grc, runtime)
    load.assert_called_once_with()
    assert "report_summary" not in grc["artifacts"]
    artifacts = result["artifacts"]
    assert artifacts["grc_summary"] == artifacts["report_summary"]
    summary = artifacts["report_summary"].splitlines()
    assert len(summary) == 3
    assert summary[:2] == ["Hallazgo 1 · Registro pendiente", "Hallazgo 2 · Revisión anual"]
    assert all("Último aviso" not in line for line in summary)
    report = artifacts["final_report_md"]
    for number, entry in enumerate(summary, 1):
        title = entry.split(" · ", 1)[1]
        assert f"### {number}. {title}" in report
    expected = sum(len(item["title"].split()) for item in result["findings"])
    assert artifacts["report_title_word_count"] == artifacts["grc_title_word_count"] == str(expected)
    assert len(result["errors"]) == 2


@pytest.mark.parametrize(("agent", "run"), [("grc", run_grc), ("report", run_report)])
def test_only_sanitized_titles_enter_executor(agent, run, monkeypatch):
    calls = []
    execute = SkillExecutor.execute

    def capture(self, request, *, agent_id, profile):
        assert agent_id == agent and profile == "lite"
        payload = request.payload.model_dump_json()
        assert "persona@example.test" not in payload and "[REDACTED_EMAIL]" in payload
        assert "reservada" not in payload and "reservado" not in payload
        calls.append(request.context.skill_id)
        return execute(self, request, agent_id=agent_id, profile=profile)

    monkeypatch.setattr(SkillExecutor, "execute", capture)
    state = _initial_state("Actas", "lite")
    state["findings"] = [finding("Acta <b>interna</b> persona@example.test")]
    artifacts = run(state, runtime_for("lite"))["artifacts"]
    assert sorted(calls) == ["shared.summarize", "shared.word_count"]
    markdown = artifacts["final_report_md"]
    assert "### Hallazgos prioritarios" in markdown and "&lt;b&gt;" in markdown
    assert "persona@example.test" not in markdown and "<b>" not in markdown


@pytest.mark.parametrize(("agent", "run"), [("grc", run_grc), ("report", run_report)])
def test_empty_case_removes_old_summary(agent, run):
    state = _initial_state("Actas", "lite")
    state["artifacts"][f"{agent}_summary"] = "anterior"
    artifacts = run(state, runtime_for("lite"))["artifacts"]
    assert f"{agent}_summary" not in artifacts
    assert artifacts[f"{agent}_title_word_count"] == "0"
    assert "### Hallazgos prioritarios" not in artifacts["final_report_md"]


def test_per_agent_permissions_and_stale_artifacts(tmp_path, monkeypatch):
    (tmp_path / "skills.yaml").write_text(
        "skills:\n  shared.word_count: {enabled: true, profiles: [lite]}\n"
        "  shared.summarize: {enabled: true, profiles: [lite]}\n", encoding="utf-8",
    )
    (tmp_path / "agents.yaml").write_text(
        "agents:\n  grc: {enabled: true, skills: [shared.word_count]}\n"
        "  report: {enabled: true, skills: [shared.summarize]}\n", encoding="utf-8",
    )
    monkeypatch.setattr("src.agents._common.load_executor", lambda: load_executor(tmp_path))
    state = _initial_state("Actas", "lite")
    state["findings"] = [finding("Revisión anual")]
    state["artifacts"] = {"grc_summary": "previo", "report_title_word_count": "99"}
    runtime = runtime_for("lite")
    grc = run_grc(state, runtime)
    assert "grc_summary" not in grc["artifacts"]
    assert "### Hallazgos prioritarios" not in grc["artifacts"]["final_report_md"]
    artifacts = run_report(grc, runtime)["artifacts"]
    assert "report_title_word_count" not in artifacts
    assert "grc_title_word_count" in artifacts and "report_summary" in artifacts
    assert "### Hallazgos prioritarios" in artifacts["final_report_md"]


def test_no_permissions_preserves_base_reports(tmp_path, monkeypatch):
    (tmp_path / "skills.yaml").write_text("skills: {}", encoding="utf-8")
    (tmp_path / "agents.yaml").write_text("agents: {}", encoding="utf-8")
    monkeypatch.setattr("src.agents._common.load_executor", lambda: load_executor(tmp_path))
    monkeypatch.setattr(SkillExecutor, "execute", lambda *a, **kw: pytest.fail("Skill no asignada"))
    state = _initial_state("Actas", "full")
    state["findings"] = [finding("Acuerdo anual")]
    runtime = runtime_for("full")
    for run in (run_grc, run_report):
        state = run(state, runtime)
        report = state["artifacts"]["final_report_md"]
        assert "Acuerdo anual" in report and "### Hallazgos prioritarios" not in report
        assert state["artifacts"].keys() == {"final_report_md"}


def test_invalid_catalog_does_not_bypass_permissions(tmp_path, monkeypatch):
    monkeypatch.setattr("src.agents._common.load_executor", lambda: load_executor(tmp_path))
    with pytest.raises(SkillConfigError):
        run_report(_initial_state("Actas", "lite"), runtime_for("lite"))
