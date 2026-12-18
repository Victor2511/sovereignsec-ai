"""Pruebas del grafo real, la CLI y la consola Streamlit con inferencia simulada."""

import json
import subprocess
import sys
from pathlib import Path
from threading import Barrier, Lock
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from src.agents._common import AgentRuntime
from src.graph.scenarios import SCENARIOS
from src.graph.workflow import Evidence, build_workflow, run_workflow
from src.main import main
from src.memory.chroma_store import ChromaStore
from src.runtime.llm_client import InferenceError, LLMClient
from src.runtime.profile_manager import load_profile
from src.state.security_state import Finding, SecurityState


@pytest.fixture
def runtime_factory(tmp_path):
    def create(name, generate=None, *, capacity=None):
        profile = load_profile(name, environ={})
        if capacity is not None:
            profile = profile.model_copy(update={"max_concurrent_agents": capacity})
        llm = Mock(spec=LLMClient)
        llm.generate.return_value = "Revisar controles con el equipo."
        llm.generate.side_effect = generate
        store = ChromaStore(tmp_path, profile=profile)
        return AgentRuntime(profile=profile, store=store, llm=llm)

    return create


@pytest.mark.parametrize(
    ("name", "expected_peak", "capacity"), [("lite", 1, None), ("full", 3, None), ("full", 2, 2)],
)
def test_compiles_and_runs_complete_graph(name, expected_peak, capacity, runtime_factory):
    lock = Lock()
    barrier = Barrier(expected_peak, timeout=8)
    active = peak = started = 0

    def generate(prompt, *, sensitivity):
        nonlocal active, peak, started
        with lock:
            started += 1
            active += 1
            peak = max(active, peak)
            first_wave = started <= expected_peak
        try:
            if first_wave:
                barrier.wait()
            return "Síntesis para analista@example.test."
        finally:
            with lock:
                active -= 1

    runtime = runtime_factory(name, generate, capacity=capacity)
    scenario = SCENARIOS["CaudalSec"]
    graph = build_workflow(runtime, scenario.evidence)
    nodes = set(graph.get_graph().nodes)
    assert {"prepare", "red_team", "blue_team", "cloud_sec", "aegis", "ai_safety", "grc", "report"} <= nodes
    assert any(node.startswith("merge_") for node in nodes) == (name == "full")

    result = run_workflow("SOC de contacto@example.test", scenario.evidence, runtime=runtime)
    assert set(result) == SecurityState.__required_keys__
    assert peak == expected_peak
    assert runtime.llm.generate.call_count == 6
    assert result["contains_sensitive_data"]
    assert any("email: 1" in entry for entry in result["redaction_log"])
    assert any("ipv4_private" in entry for entry in result["redaction_log"])
    assert "[REDACTED_INTERNAL_IP]" in result["sanitized_context"]
    assert len(result["retrieved_controls"]) == runtime.profile.rag_top_k
    assert all(set(finding) == Finding.__required_keys__ for finding in result["findings"])
    assert {"soc-auth-failures", "soc-suspicious-domain", "ais-sensitive-context"} <= {
        finding["id"] for finding in result["findings"]
    }
    assert {"blue_team_sigma_yml", "blue_team_yara", "final_report_md"} <= result["artifacts"].keys()
    assert "## Anexo técnico" in result["artifacts"]["final_report_md"]
    assert {"blue_team_evidence_timeline", "cloud_sec_control_mapping", "red_team_report_validation"} <= (
        result["artifacts"].keys()
    )
    # El correo pertenece al alcance. El documento contiene seis IPv4 privadas.
    assert json.loads(result["artifacts"]["aegis_redaction_summary"]) == {
        "total": 6, "by_category": {"ipv4_private": 6},
    }
    assert json.loads(result["artifacts"]["ai_safety_risk_classification"])["by_risk"]["sensitive_disclosure"] == 1
    for agent in ("grc", "report"):
        assert result["artifacts"][f"{agent}_summary"].startswith("Hallazgo 1 · ")
        assert int(result["artifacts"][f"{agent}_title_word_count"]) > 0
    assert result["artifacts"]["final_report_md"].count("### Hallazgos prioritarios") == 1
    assert not result["errors"]
    for private in ("contacto@example.test", "10.14.2.7", "analista@example.test"):
        assert private not in json.dumps(result)
        assert all(private not in call.args[0] for call in runtime.llm.generate.call_args_list)


def test_full_graph_keeps_deterministic_findings_when_inference_fails(runtime_factory):
    def unavailable(*args, **kwargs):
        raise InferenceError("detalle interno que no debe llegar al reporte")

    runtime = runtime_factory("full", unavailable)
    scenario = SCENARIOS["ViaLens"]
    first = run_workflow(scenario.target_scope, scenario.evidence, runtime=runtime)
    second = run_workflow(scenario.target_scope, scenario.evidence, runtime=runtime)
    assert first["findings"] == second["findings"]
    assert first["retrieved_controls"] == second["retrieved_controls"]
    assert first["errors"] == second["errors"]
    assert {"iac-open-ingress", "iac-root", "iac-privileged"} <= {f["id"] for f in first["findings"]}
    assert first["artifacts"]["final_report_md"] == second["artifacts"]["final_report_md"]
    assert sorted(first["errors"]) == [
        f"{agent}: inferencia no disponible."
        for agent in ("ai_safety", "blue_team", "cloud_sec", "grc", "red_team", "report")
    ]
    assert "detalle interno" not in first["artifacts"]["final_report_md"]


def test_cli_checks_configuration_and_runs_without_a_configured_provider(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path))
    monkeypatch.setenv("LLM_PROVIDER", "invalid-provider-for-test")

    assert main(["check", "--profile", "lite"]) == 0
    status = capsys.readouterr().out
    assert "Grafo compilado" in status and "Proveedor LLM sin configuración válida." in status
    executed = subprocess.run(
        [sys.executable, "src/main.py", "run", "--profile", "full", "--scenario", "ViaLens"],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        check=True,
        timeout=30,
    )
    report = executed.stdout.decode("utf-8")
    assert "## Resumen ejecutivo" in report and "Contenedor privilegiado" in report
    assert "## Anexo técnico" in report


def test_streamlit_aegis_profile_redaction_download_and_reset(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma"))
    monkeypatch.setenv("LLM_PROVIDER", "invalid-provider-for-test")
    path = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"
    app = AppTest.from_file(str(path), default_timeout=20).run()
    assert not app.exception
    app.radio(key="execution_profile").set_value("lite")
    app.text_area(key="aegis_paste_text").set_value("Correo: contacto@example.test")
    app.button(key="aegis_run_btn").click().run()
    assert not app.exception
    result = app.session_state["aegis_last_result"][0]
    assert result["profile"] == "lite"
    assert result["sanitized_context"] == "Correo: [REDACTED_EMAIL]"
    assert any("correo (1)" in caption.value for caption in app.caption)
    assert any(b.key == "aegis_download_sanitized" for b in app.get("download_button"))
    app.button(key="aegis_clear_btn").click().run()
    assert not app.exception
    assert "aegis_last_result" not in app.session_state


def test_rejects_empty_evidence_without_creating_runtime(runtime_factory):
    runtime = runtime_factory("lite")
    with pytest.raises(ValueError, match="obligatorios"):
        run_workflow("Laboratorio", Evidence(" "), runtime=runtime)
    runtime.llm.generate.assert_not_called()
