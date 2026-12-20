import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import httpx
import pytest

from src.agents._common import AgentRuntime
from src.graph.workflow import Evidence, run_workflow
from src.intelligence.llm import LLMClient
from src.intelligence.llm.routing import TASKS, mode_for, select_mode
from src.runtime.profile_manager import load_profile

TEXT = "la política exige registrar cada revisión documental."
SETTINGS = {"LLM_PROVIDER": "ollama", "ALLOW_EXTERNAL_API": "true", "DEEPSEEK_API_KEY": "fake-key"}


@pytest.fixture
def calls(monkeypatch):
    sent = []

    def send(self, request, **kwargs):
        body = json.loads(request.content)
        sent.append((request.url.host, body))
        if request.url.host == "localhost":
            assert "authorization" not in request.headers
            result = {"response": "local"}
        else:
            assert request.url.host == "api.deepseek.com"
            assert request.headers["authorization"] == "Bearer fake-key"
            result = {"choices": [{"message": {"content": "resultado persona@example.org"}}]}
        return httpx.Response(200, request=request, json=result)

    monkeypatch.setattr(httpx.Client, "send", send)
    monkeypatch.setattr("src.graph.workflow.load_environment", lambda: dict(SETTINGS))
    return sent


def execute(mode, text=TEXT, *, approved=True, profile="lite", kind="notes", scope="alcance PRIVADO"):
    settings = load_profile(profile, environ={})
    store = Mock()
    store.query_controls.return_value = ["control PRIVADO"]
    llm = LLMClient(settings, environ={"LLM_PROVIDER": "ollama"}) if mode != "cloud" else None
    runtime = AgentRuntime(profile=settings, store=store, llm=llm)
    with select_mode(mode):
        return run_workflow(scope, Evidence(text, kind), runtime=runtime, public_notes=approved,
                            document_analysis=True)


@pytest.mark.parametrize("mode", ["hybrid", "cloud"])
@pytest.mark.parametrize("profile", ["lite", "full"])
def test_seven_cloud_agents(calls, mode, profile):
    state = execute(mode, profile=profile)
    assert len(calls) == 7, (state["errors"], state["redaction_log"])
    prompts = [body["messages"][0]["content"] for _, body in calls]
    assert all(TEXT in prompt and "PRIVADO" not in prompt for prompt in prompts)
    for agent, task in TASKS.items():
        assert sum(task in prompt for prompt in prompts) == 1
        assert state["artifacts"][agent + "_provider"] == "deepseek"
        assert "persona@" not in state["artifacts"][agent + "_analysis"]
        assert agent in state["artifacts"]["final_report_md"]


@pytest.mark.parametrize("mode", ["cloud", "hybrid"])
@pytest.mark.parametrize("text,approved", [("contacto persona@example.org", True), ("[REDACTED_EMAIL]", True),
                                           (TEXT, False)])
def test_closed_by_default(calls, mode, text, approved):
    execute(mode, text, approved=approved)
    assert all(host == "localhost" for host, _ in calls)
    assert bool(calls) == (mode == "hybrid")


def test_local_no_cloud(calls):
    execute("local")
    assert len(calls) == 7 and all(host == "localhost" for host, _ in calls)


@pytest.mark.parametrize("kind", ["logs", "http", "iac"])
def test_reject_private_formats(calls, kind):
    with pytest.raises(ValueError):
        execute("cloud", kind=kind)
    assert not calls


def test_isolated_selection():
    def check(mode):
        with select_mode(mode):
            return mode_for({})
    with ThreadPoolExecutor(3) as pool:
        modes = ["local", "cloud", "hybrid"] * 8
        assert list(pool.map(check, modes)) == modes
    assert mode_for({}) == "local"


def test_sensitive_scope_blocks_cloud(calls):
    execute("cloud", scope="contacto personal@example.test")
    assert not calls


def test_global_permission_required(calls, monkeypatch):
    from src.intelligence.llm import ExternalInferenceBlocked
    monkeypatch.setattr("src.graph.workflow.load_environment", lambda: dict(SETTINGS, ALLOW_EXTERNAL_API="false"))
    with pytest.raises(ExternalInferenceBlocked):
        execute("cloud")
    assert not calls


def test_cli_routes_public_notes(calls, monkeypatch, tmp_path, capsys):
    from src.main import main
    store = Mock()
    store.query_controls.return_value = []
    monkeypatch.setattr("src.runtime.dependencies.ChromaStore", lambda **kwargs: store)
    file = tmp_path / "public.txt"
    file.write_text(TEXT, encoding="utf8")
    args = ["run", "--mode", "cloud", "--profile", "lite", "--kind", "notes", "--evidence-file", str(file)]
    with pytest.raises(SystemExit):
        main(args)
    assert not calls
    assert main(args + ["--confirm-public"]) == 0
    assert len(calls) == 7
    assert "deepseek" in capsys.readouterr().out


def test_streamlit_whole_graph(calls, monkeypatch, tmp_path):
    from streamlit.testing.v1 import AppTest
    from src.runtime.profile_manager import PROJECT_ROOT

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")
    monkeypatch.setattr("src.ui.inference.load_environment", lambda: dict(SETTINGS, INFERENCE_MODE="local"))
    store = Mock()
    store.query_controls.return_value = []
    monkeypatch.setattr("src.runtime.dependencies.ChromaStore", lambda **kwargs: store)
    app = AppTest.from_file(str(PROJECT_ROOT / "src/ui/app.py"), default_timeout=30).run()
    assert not app.exception and not any("Consulta pública" in tab.label for tab in app.tabs)
    app.selectbox(key="inference_mode").set_value("cloud").run()
    assert not calls
    app.text_area(key="notes_cloud").set_value(TEXT)
    app.checkbox(key="approve_cloud").check()
    next(b for b in app.button if b.label == "Ejecutar los siete agentes").click().run()
    assert not app.exception and len(calls) == 7
    assert any(button.label == "Descargar informe de los agentes" for button in app.get("download_button"))
