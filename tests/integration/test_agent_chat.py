import json

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from src.intelligence.llm import ExternalInferenceBlocked
from src.runtime.profile_manager import PROJECT_ROOT
from src.services.agent_chat import ROLES, reply

ENV = {"DEEPSEEK_API_KEY": "fake-test", "ALLOW_EXTERNAL_API": "true", "INFERENCE_MODE": "local"}


@pytest.fixture
def calls(monkeypatch):
    requests = []

    def send(self, request, **kwargs):
        assert str(request.url) == "https://api.deepseek.com/chat/completions"
        messages = json.loads(request.content)["messages"]
        requests.append(messages)
        return httpx.Response(200, request=request, json={"choices": [{"message": {"content": "respuesta breve"}}]})

    monkeypatch.setattr(httpx.Client, "send", send)
    return requests


@pytest.mark.parametrize("agent", ROLES)
def test_roles_and_history(calls, agent):
    previous = [(f"consulta {n}", "respuesta") for n in range(5)]
    reply(agent, "siguiente", previous, confirmed=True, profile="lite", settings=ENV)
    messages, = calls
    assert messages[0]["role"] == "system" and ROLES[agent][0] in messages[0]["content"]
    assert [m["content"] for m in messages[1::2]] == ["consulta 2", "consulta 3", "consulta 4", "siguiente"]


def test_privacy(calls):
    for text, consent in [("pregunta", False), ("persona@example.test", True), ("[REDACTED_EMAIL]", True)]:
        with pytest.raises(ExternalInferenceBlocked):
            reply("aegis", text, [], confirmed=consent, profile="lite", settings=ENV)
    assert not calls
    reply("report", "resumen", [("privado", "persona@example.test")], confirmed=True, profile="lite", settings=ENV)
    assert len(calls[0]) == 2


def test_app_chat_switch_and_reset(tmp_path, monkeypatch, calls):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")
    monkeypatch.setattr("src.ui.agent_chat.load_environment", lambda: ENV)
    monkeypatch.setattr("src.ui.inference.load_environment", lambda: ENV)
    app = AppTest.from_file(str(PROJECT_ROOT / "src/ui/app.py"), default_timeout=25).run()
    app.selectbox(key="inference_mode").set_value("cloud").run()
    assert not app.exception and not calls
    for agent in ROLES:
        assert app.chat_input(key=f"deepseek_{agent}_input").disabled
    for agent, text in [("blue_team", "registro de actividad"), ("blue_team", "amplía"), ("grc", "controles")]:
        app.checkbox(key=f"deepseek_{agent}_consent").check().run()
        app.chat_input(key=f"deepseek_{agent}_input").set_value(text).run()
        assert not app.exception
    assert [len(c) for c in calls] == [2, 4, 2]
    assert "registro de actividad" not in str(calls[-1])
    app.button(key="deepseek_blue_team_reset").click().run()
    assert not app.exception and "deepseek_blue_team" not in app.session_state
    assert len(app.session_state["deepseek_grc"]) == 1
    app.selectbox(key="inference_mode").set_value("local").run()
    assert not app.exception and len(calls) == 3
    assert not any((item.key or "").startswith("deepseek_") for item in app.chat_input)
