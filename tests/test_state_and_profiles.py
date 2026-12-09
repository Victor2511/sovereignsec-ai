"""Pruebas unitarias para SecurityState y gestión de perfiles full/lite."""

import pytest
from pydantic import ValidationError

from src.runtime.profile_manager import load_profile
from src.state.security_state import SecurityState


@pytest.mark.parametrize(
    ("name", "mode", "concurrency", "context"),
    [("full", "parallel_capable", 3, 16384), ("lite", "strict_sequential", 1, 4096)],
)
def test_loads_profile_from_environment(name, mode, concurrency, context):
    profile = load_profile(environ={"PROFILE": name})

    assert profile.name == name
    assert profile.execution_mode == mode
    assert profile.max_concurrent_agents == concurrency
    assert profile.max_context_tokens == context


def test_explicit_profile_and_model_override():
    profile = load_profile("full", environ={"PROFILE": "lite", "OLLAMA_MODEL_FULL": "local:7b"})

    assert profile.name == "full"
    assert profile.default_ollama_model == "local:7b"
    assert load_profile(environ={}).name == "full"


def test_rejects_unknown_profile():
    with pytest.raises(ValueError, match="PROFILE"):
        load_profile(environ={"PROFILE": "typo"})


def test_rejects_lite_with_parallel_concurrency(tmp_path):
    path = tmp_path / "profiles.yaml"
    path.write_text(
        """profiles:
  lite:
    description: Perfil de prueba
    execution_mode: strict_sequential
    max_concurrent_agents: 2
    max_context_tokens: 4096
    rag_top_k: 3
    default_ollama_model: local:test
    enable_deep_classifiers: false
""",
        encoding="utf-8",
    )

    with pytest.raises(ValidationError, match="un solo agente"):
        load_profile("lite", config_path=path, environ={})


def test_security_state_preserves_privacy_fields():
    assert {"sanitized_context", "contains_sensitive_data", "redaction_log"} <= SecurityState.__required_keys__
