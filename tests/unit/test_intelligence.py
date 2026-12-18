"""Contratos de la capa de inteligencia sin proveedores reales."""

import struct
from hashlib import sha256
from unittest.mock import Mock

import httpx
import pytest

from src.intelligence import llm
from src.intelligence.embeddings import VECTOR_SIZE, embed
from src.intelligence.rag import build_prompt, clip_utf8, interleave_controls, merge_controls, retrieve_controls
from src.privacy.aegisdoc import AegisDoc
from src.runtime import llm_client


def test_legacy_path_preserves_class_and_exception_identity():
    assert llm_client.LLMClient is llm.LLMClient
    assert llm_client.InferenceError is llm.InferenceError
    assert llm_client.ExternalInferenceBlocked is llm.ExternalInferenceBlocked


@pytest.mark.parametrize("body", [{}, {"response": None}, {"response": "  "}, {"response": ["texto"]}])
def test_invalid_provider_response_uses_public_error(body):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    client = llm.LLMClient(environ={}, transport=transport)
    with pytest.raises(llm_client.InferenceError):
        client.generate("Texto de prueba")


def test_embedding_matches_phase_five_binary_vector():
    # Huella de 1024 doubles little-endian calculada antes de mover el algoritmo.
    vector = embed("Acceso y gestión ISO/IEC 27001:2022")
    assert len(vector) == VECTOR_SIZE == 1024
    assert sha256(struct.pack("<1024d", *vector)).hexdigest() == (
        "36a29a2f53a3d883a1f6038082ea9f416dddbd95ee1222891a7c59367065b0f3"
    )
    assert sum(x * x for x in vector) == pytest.approx(1)


def test_embedding_normalizes_case_accents_and_empty_input():
    assert embed("GESTIÓN de Actas") == embed("gestion de actas")
    assert embed("   ") == [0.0] * VECTOR_SIZE


def test_retrieval_limits_and_sanitizes_documents():
    store = Mock()
    store.query_controls.return_value = ["Contacto: persona@example.test", "Acta", "Anexo"]
    controls = retrieve_controls(store, "Documentación", aegisdoc=AegisDoc(), top_k=2)
    store.query_controls.assert_called_once_with("Documentación")
    assert controls == ["Contacto: [REDACTED_EMAIL]", "Acta"]


@pytest.mark.parametrize("summarize,expected", [
    (True, ["A", "B", "C"]),
    (False, ["A", "C", "B"]),
])
def test_control_priority_and_deduplication(summarize, expected):
    result = merge_controls(["A", "B"], ["C", "A", "B", "D"], summarize_all=summarize, top_k=3)
    assert result == expected


def test_interleaving_with_empty_and_unequal_branches():
    assert interleave_controls([["A", "B"], [], ["A", "C", "D"], ["E"]], top_k=4) == ["A", "E", "B", "C"]
    assert interleave_controls([], top_k=3) == []


def test_prompt_is_bounded_in_bytes_and_preserves_utf8():
    assert clip_utf8("áé", 3) == "á"
    prompt = build_prompt(
        query="Actas", sanitized_scope="Archivo", findings=[], controls=["á" * 500],
        analyst_guidance="", sanitize=lambda text: text, input_budget=420,
    )
    assert "Referencias recuperadas:" in prompt and "á" in prompt
    assert len(prompt.encode("utf-8")) <= 420 and "�" not in prompt
