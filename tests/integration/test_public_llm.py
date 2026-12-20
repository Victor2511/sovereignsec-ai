import io
import json
import sys

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from src.intelligence.llm import ExternalInferenceBlocked, InferenceError
from src.main import main
from src.services.public_llm import ask_public, public_client

CLOUD = {"LLM_PROVIDER": "deepseek", "ALLOW_EXTERNAL_API": "true", "DEEPSEEK_API_KEY": "fake-credential"}
TEXT = "Resume los principios de conservación documental."


@pytest.mark.parametrize("model", ["deepseek-flash", "deepseek-v4-pro"])
def test_official_request_and_minimal_context(model, caplog):
    def handle(request):
        assert str(request.url) == "https://api.deepseek.com/chat/completions"
        assert request.headers["authorization"] == "Bearer fake-credential"
        assert json.loads(request.content) == {
            "model": model, "stream": False, "max_tokens": 2048, "thinking": {"type": "disabled"},
            "messages": [{"role": "user", "content": TEXT}],
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": "Resumen"}}]})

    env = dict(CLOUD, LLM_PROVIDER="ollama", DEEPSEEK_MODEL=model)
    assert ask_public("deepseek", TEXT, confirmed=True, environ=env,
                      transport=httpx.MockTransport(handle)) == "Resumen"
    assert env["LLM_PROVIDER"] == "ollama"
    assert "fake-credential" not in caplog.text and TEXT not in caplog.text


def test_legacy_official_settings():
    env = dict(LLM_PROVIDER="deepseek", EXTERNAL_API_KEY="fake", ALLOW_EXTERNAL_API="true",
               EXTERNAL_API_BASE_URL="https://api.deepseek.com/v1", EXTERNAL_API_MODEL="deepseek-chat")
    assert public_client(None, environ=env)[:2] == ("deepseek", "deepseek-flash")


@pytest.mark.parametrize("changes", [
    {"DEEPSEEK_API_KEY": ""}, {"DEEPSEEK_API_KEY": "bad\nkey"}, {"DEEPSEEK_MODEL": "invalid"},
    {"EXTERNAL_API_BASE_URL": "https://api.deepseek.com.example.test"},
    {"EXTERNAL_API_BASE_URL": "http://api.deepseek.com"},
])
def test_invalid_configuration(changes):
    with pytest.raises(ValueError):
        public_client(None, environ={**CLOUD, **changes})


@pytest.mark.parametrize("text,consent,enabled", [
    (TEXT, False, "true"), (TEXT, True, "false"), ("persona@example.test", True, "true"),
    ("[REDACTED_EMAIL]", True, "true"), ("sk-" + "a" * 32, True, "true"),
])
def test_never_send_private_or_unapproved(text, consent, enabled):
    env = dict(CLOUD, ALLOW_EXTERNAL_API=enabled)
    with pytest.raises(ExternalInferenceBlocked):
        ask_public(None, text, confirmed=consent, environ=env,
                   transport=httpx.MockTransport(lambda _: pytest.fail("No enviar")))


def test_offline_validation_rejects_remote_ollama():
    with pytest.raises(ValueError, match="loopback"):
        public_client("ollama", environ={"OLLAMA_BASE_URL": "https://other.example.test"})


def test_local_choice_never_sends_key():
    def handle(request):
        assert request.url.host == "localhost" and "authorization" not in request.headers
        assert json.loads(request.content)["model"] == "modelo-local"
        return httpx.Response(200, json={"response": "Local"})
    assert ask_public("ollama", TEXT, profile="lite", environ=dict(CLOUD, OLLAMA_MODEL_LITE="modelo-local"),
                      transport=httpx.MockTransport(handle)) == "Local"


@pytest.mark.parametrize("code", [307, 401, 402, 429, 503])
def test_no_redirect_retry_or_fallback(code):
    calls = []

    def handle(request):
        calls.append(request.url.host)
        return httpx.Response(code, text="privado", headers={"Location": "https://other.example.test"})

    with pytest.raises(InferenceError, match=str(code)) as error:
        ask_public(None, TEXT, confirmed=True, environ=CLOUD, transport=httpx.MockTransport(handle))
    assert calls == ["api.deepseek.com"] and "privado" not in str(error.value)


def test_cli_no_spend(monkeypatch, capsys):
    monkeypatch.setattr("src.runtime.profile_manager.load_environment", lambda: CLOUD)
    monkeypatch.setattr(httpx.Client, "post", lambda *a, **kw: pytest.fail("No enviar"))
    assert main(["public-llm", "--check"]) == 0
    output = capsys.readouterr().out
    assert "deepseek-flash" in output and "fake-credential" not in output
    with pytest.raises(SystemExit):
        main(["public-llm"])


def test_cli_send(monkeypatch, capsys):
    monkeypatch.setattr("src.runtime.profile_manager.load_environment", lambda: CLOUD)
    monkeypatch.setattr(sys, "stdin", io.StringIO(TEXT))
    def handle(self, request, **kwargs):
        assert json.loads(request.content)["messages"][0]["content"] == TEXT
        return httpx.Response(200, request=request, json={"choices": [{"message": {"content": "OK"}}]})
    monkeypatch.setattr(httpx.Client, "send", handle)
    assert main(["public-llm", "--confirm-public"]) == 0
    assert capsys.readouterr().out.strip() == "OK"


def test_streamlit_opt_in(monkeypatch):
    calls = []

    def review(scope, evidence, **kwargs):
        calls.append((evidence.text, kwargs["public_notes"]))
        return {"contains_sensitive_data": False, "artifacts": {"final_report_md": "Informe"}, "errors": []}

    monkeypatch.setattr("src.ui.inference.run_workflow", review)
    monkeypatch.setattr("src.ui.inference.load_environment", lambda: dict(CLOUD, INFERENCE_MODE="local"))
    app = AppTest.from_string(
        "from src.ui.inference import global_selector, document_workflow\n"
        "from src.intelligence.llm.routing import select_mode\n"
        "with select_mode(global_selector()): document_workflow('lite')"
    ).run()
    app.text_area[0].set_value("Texto interno")
    app.selectbox[0].set_value("cloud").run()
    assert not app.exception and not app.text_area[0].value and not app.checkbox[0].value
    app.text_area[0].set_value(TEXT)
    app.button[0].click().run()
    assert app.warning and not calls
    app.text_area[0].set_value(TEXT)
    app.checkbox[0].check()
    app.button[0].click().run()
    assert not app.exception and calls == [(TEXT, True)]
