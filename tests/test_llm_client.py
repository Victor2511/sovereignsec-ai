"""Pruebas HTTP simuladas del cliente y del bloqueo de datos sensibles."""

import json

import httpx
import pytest

from src.runtime.llm_client import ExternalInferenceBlocked, InferenceError, LLMClient

EXTERNAL_SETTINGS = {
    "LLM_PROVIDER": "deepseek",
    "ALLOW_EXTERNAL_API": "true",
    "EXTERNAL_API_BASE_URL": "https://provider.example.test/v1",
    "EXTERNAL_API_KEY": "test-credential",
    "EXTERNAL_API_MODEL": "test-model",
}


@pytest.mark.parametrize(
    ("settings", "context", "extra"),
    [pytest.param({}, 8192, {}, id="default"), pytest.param({"PROFILE": "lite"}, 4096, {"keep_alive": 0}, id="lite")],
)
def test_default_ollama_redacts_text_and_caps_context(settings, context, extra):
    def handle(request):
        assert str(request.url) == "http://localhost:11434/api/generate"
        assert "Authorization" not in request.headers
        assert json.loads(request.content) == {
            "model": "pentest-coder:latest",
            "prompt": "Contacto: [REDACTED_EMAIL]",
            "stream": False,
            "options": {"num_ctx": context},
            **extra,
        }
        return httpx.Response(200, json={"response": "resultado"})

    client = LLMClient(environ=settings, transport=httpx.MockTransport(handle))

    assert client.generate("Contacto: test@example.test") == "resultado"


@pytest.mark.parametrize(
    ("settings", "prompt", "sensitivity"),
    [
        ({"ALLOW_EXTERNAL_API": "false"}, "Texto público", "public"),
        ({}, "Texto interno", "internal"),
        ({}, "Texto forense", "forensic"),
        ({}, "Contacto: test@example.test", "public"),
        ({}, "Contacto: [REDACTED_EMAIL]", "public"),
    ],
)
def test_blocks_external_requests_before_network(settings, prompt, sensitivity):
    def handle(request):
        pytest.fail("Una solicitud bloqueada no debe llegar al transporte.")

    client = LLMClient(
        environ={**EXTERNAL_SETTINGS, **settings}, transport=httpx.MockTransport(handle)
    )

    with pytest.raises(ExternalInferenceBlocked):
        client.generate(prompt, sensitivity=sensitivity)


def test_external_api_sends_public_text_and_audits_without_prompt_or_key(caplog):
    public_text = "Material público de ejemplo"

    def handle(request):
        assert str(request.url) == "https://provider.example.test/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-credential"
        assert json.loads(request.content) == {
            "model": "test-model",
            "messages": [{"role": "user", "content": public_text}],
            "stream": False,
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": "resultado"}}]})

    caplog.set_level("INFO", logger="src.runtime.llm_client")
    client = LLMClient(environ=EXTERNAL_SETTINGS, transport=httpx.MockTransport(handle))

    assert client.generate(public_text, sensitivity="public") == "resultado"
    assert "Inferencia externa completada." in caplog.text
    assert public_text not in caplog.text
    assert "test-credential" not in caplog.text


def test_ollama_rejects_non_loopback_endpoint():
    client = LLMClient(environ={"OLLAMA_BASE_URL": "http://remote.example.test:11434"})

    with pytest.raises(ValueError, match="loopback"):
        client.generate("Texto de prueba")


def test_external_inference_does_not_follow_redirects():
    def handle(request):
        assert request.url.host == "provider.example.test"
        return httpx.Response(307, headers={"Location": "https://other.example.test"})

    client = LLMClient(environ=EXTERNAL_SETTINGS, transport=httpx.MockTransport(handle))

    with pytest.raises(InferenceError, match="HTTP 307"):
        client.generate("Texto público", sensitivity="public")
