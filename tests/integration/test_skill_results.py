"""Intercambio entre CLI y Streamlit con entradas sintéticas y sin proveedor externo."""

from copy import deepcopy
import json
import subprocess
import sys
from unittest.mock import Mock

from pydantic import ValidationError
import pytest
from streamlit.testing.v1 import AppTest

from src.agents._common import AgentRuntime
from src.agents.grc_agent import run_grc
from src.graph.workflow import Evidence, _initial_state, run_workflow
from src.main import main
from src.runtime.profile_manager import load_profile
from src.services.skill_results import SkillReport, describe, skill_report
from src.skills import load_executor
from src.skills.catalog import AGENTS


@pytest.fixture
def runtime():
    def create(profile):
        store = Mock()
        store.query_controls.return_value = []
        return AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)
    return create


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_cli_and_streamlit_share_graph_results(profile, runtime, capsys, monkeypatch):
    state = run_workflow("Actas", Evidence("2026-01-01T12:00:00Z persona@example.test", "logs", "a.log"),
                         runtime=runtime(profile))
    state["artifacts"]["private_extra"] = "NO_EXPORTAR"
    original = deepcopy(state)
    run = Mock(return_value=state)
    monkeypatch.setattr("src.main.run_workflow", run)
    args = ["run", "--profile", profile]
    assert main(args) == 0
    markdown = capsys.readouterr().out
    assert markdown == state["artifacts"]["final_report_md"]
    assert main([*args, "--skills"]) == 0
    text = capsys.readouterr().out
    assert text.startswith(markdown)
    assert main([*args, "--skills", "json"]) == 0
    raw = capsys.readouterr().out
    assert "persona@example.test" not in raw and "NO_EXPORTAR" not in raw and "final_report_md" not in raw
    report = SkillReport.model_validate_json(raw)
    assert report == skill_report(state["artifacts"], profile)
    executor = load_executor()
    assert {(row.agent, row.skill_id) for row in report.results} == {
        (agent, skill) for agent in AGENTS for skill in executor.allowed(agent, profile)
    }
    assert len(report.results) == 11
    for row in report.results:
        assert row.status in ("ok", "empty")
        assert row.skill_id in text and describe(row).splitlines()[0] in text
    assert state == original and run.call_count == 3
    app = AppTest.from_string(
        "import streamlit as st\nfrom src.ui.skill_results import show_imported_results\n"
        "from unittest.mock import patch, Mock\n"
        "upload = Mock(size=len(st.session_state.raw), getvalue=lambda: st.session_state.raw)\n"
        "with patch.object(st, 'file_uploader', return_value=upload): show_imported_results()"
    )
    app.session_state["raw"] = raw.encode("utf-8-sig")
    app.run(timeout=15)
    assert not app.exception and not app.warning
    assert [t.value for t in app.text] == [describe(row) for row in report.results]
    assert "workflow_last_state" not in app.session_state
    app.session_state["raw"] = b'{"version":999,"private":"NO_EXPORTAR"}'
    app.run()
    assert not app.exception and app.warning and not app.text
    assert "NO_EXPORTAR" not in app.warning[0].value


def test_empty_skipped_error_and_valid_unmapped(runtime):
    state = run_grc(_initial_state("Actas", "lite"), runtime("lite"))
    artifacts = state["artifacts"]
    assert all(row.status == "empty" for row in skill_report(artifacts, "lite", agent="grc").results)
    artifacts.pop("grc_summary_empty")
    artifacts["grc_evidence_coverage"] = '{"total":0,"covered":0,"missing":[],"unmapped":[1]}'
    artifacts["grc_title_word_count"] = "NO_EXPORTAR"
    result = skill_report(artifacts, "lite", agent="grc")
    assert {row.skill_id: row.status for row in result.results} == {
        "grc.evidence_coverage": "ok", "shared.summarize": "skipped", "shared.word_count": "error",
    }
    assert "NO_EXPORTAR" not in result.model_dump_json()


@pytest.mark.parametrize("bad", [None, {}, "NO_EXPORTAR", '{"total":-1,"by_category":{}}'])
def test_invalid_artifact_is_isolated(bad):
    report = skill_report({"aegis_redaction_summary": bad, "report_title_word_count": "3"}, "lite")
    assert report.results[0].status == "error"
    assert report.results[-1].status == "ok"
    assert "NO_EXPORTAR" not in report.model_dump_json()


@pytest.mark.parametrize("change", ["agent", "version", "extra", "duplicate", "output", "status"])
def test_reject_inconsistent_import(change):
    data = skill_report({"grc_title_word_count": "5"}, "full", agent="grc").model_dump(mode="json")
    row = data["results"][-1]
    if change == "agent":
        row["agent"] = "aegis"
    elif change == "version":
        data["version"] = 99
    elif change == "extra":
        data["artifacts"] = {}
    elif change == "duplicate":
        data["results"].append(row)
    elif change == "output":
        row["output"] = {"text": "Otro contrato"}
    else:
        row["status"] = "empty"
    with pytest.raises(ValidationError):
        SkillReport.model_validate_json(json.dumps(data))


@pytest.mark.parametrize("agent", ["aegis", "ai_safety", "grc"])
def test_local_panel_limits_results_to_current_agent(agent):
    app = AppTest.from_string(
        "from src.ui.skill_results import show_local_results\n"
        f"show_local_results({{'artifacts': {{'grc_title_word_count': '1'}}, 'profile': 'lite'}}, '{agent}')"
    ).run(timeout=15)
    assert not app.exception
    assert len(app.markdown) == (3 if agent == "grc" else 1)
    assert all(agent in md.value for md in app.markdown)
    assert any(b.key == f"skills_download_{agent}" for b in app.get("download_button"))


def test_cli_json_stdout_in_subprocess(tmp_path, monkeypatch):
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path))
    monkeypatch.setenv("LLM_PROVIDER", "invalid-provider-for-test")
    result = subprocess.run(
        [sys.executable, "-m", "src.main", "run", "--skills", "json", "--profile", "lite"],
        capture_output=True, check=True, timeout=45,
    )
    report = SkillReport.model_validate_json(result.stdout)
    assert report.profile == "lite" and len(report.results) == 11


def test_grc_session_keeps_original_profile_and_separate_workflow(tmp_path, monkeypatch):
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path)
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma"))
    monkeypatch.setenv("LLM_PROVIDER", "invalid-provider-for-test")
    script = "from src.ui.grc import show_grc\nshow_grc('lite')"
    app = AppTest.from_string(script, default_timeout=20).run()
    assert not app.exception
    button = next(b for b in app.button if b.key.startswith("grc_consolidate_btn_"))
    button.click().run()
    assert not app.exception
    assert any(b.key == "skills_download_grc" for b in app.get("download_button"))
    restored = AppTest.from_string(script.replace("lite", "full"), default_timeout=20)
    restored.session_state["workflow_last_state"] = _initial_state("Actas", "full")
    restored.session_state["workflow_last_state"]["artifacts"] = {"report_title_word_count": "5"}
    restored.run()
    assert not restored.exception
    assert any("Perfil lite" in c.value for c in restored.caption)
    assert any(b.key == "skills_download_workflow" for b in restored.get("download_button"))
    assert any(t.value == "5 palabras en los títulos." for t in restored.text)
