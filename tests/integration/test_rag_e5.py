"""E5 se comprueba sin red, sin descargar pesos y sin tocar la memoria del usuario."""

from unittest.mock import Mock

import pytest

from src.intelligence.embeddings.e5 import E5, verified
from src.intelligence.rag.ranking import fuse_controls, semantic_controls
from src.memory.chroma_store import ChromaStore
from src.memory.e5_index import COLLECTION
from src.runtime.profile_manager import load_profile


class Encoder:
    def __init__(self, folder):
        self.folder = folder
        self.calls = []

    def encode(self, text, *, passage):
        self.calls.append((text, passage))
        return ([1., 0.] if "respaldo" in text else [0., 1.]) + [0.] * 382


@pytest.mark.parametrize("mode", ["legacy", "hybrid"])
def test_old_modes_never_load_e5(tmp_path, monkeypatch, mode):
    factory = Mock(side_effect=AssertionError)
    monkeypatch.setattr("src.memory.e5_index.E5", factory)
    store = ChromaStore(tmp_path, rag_mode=mode)
    try:
        store.seed_baseline_controls()
        assert store.query_context_controls("copias de seguridad")
        assert store.e5_status == "disabled"
        factory.assert_not_called()
        assert COLLECTION not in {c.name for c in store._client.list_collections()}
    finally:
        store._client.close()


def test_sync_reopen_and_update_without_replacing_legacy(tmp_path, monkeypatch):
    monkeypatch.setattr("src.memory.e5_index.E5", Encoder)
    monkeypatch.setattr("src.memory.chroma_store.load_environment",
                        lambda: {"RAG_MODE": "e5", "E5_MODEL_DIR": str(tmp_path)})
    store = ChromaStore(tmp_path)
    try:
        store.index_document("semantic_grc", "private-id", "respaldo user@example.test")
        store.index_document("episodic_findings", "other", "otro")
        assert store.query_controls(" ") == [] and store.e5_status == "pending"
        assert store.query_controls("respaldo user@example.test") == ["respaldo [REDACTED_EMAIL]"]
        assert store.e5_status == "ready"
        assert store._e5.model.folder == tmp_path
        assert store._e5.model.calls == [("respaldo [REDACTED_EMAIL]", True),
                                         ("respaldo [REDACTED_EMAIL]", False)]
        index = store._e5.index.get(include=["documents", "embeddings"])
        assert len(index["ids"]) == 1 and index["documents"] == [None]
        assert index["embeddings"].shape == (1, 384)
        assert store._collections["semantic_grc"].get(include=["embeddings"])["embeddings"].shape == (1, 1024)
    finally:
        store._client.close()

    reopened = ChromaStore(tmp_path, rag_mode="e5")
    try:
        assert reopened.query_context_controls("respaldo")
        assert reopened._e5.model.calls == [("respaldo", False)]
        reopened.index_document("semantic_grc", "private-id", "otro control")
        assert reopened.query_controls("respaldo") == []
        assert reopened.query_controls("otro") == ["otro control"]
        assert reopened._e5.index.count() == 1
        assert reopened.query_documents("episodic_findings", "otro") == ["otro"]
    finally:
        reopened._client.close()


@pytest.mark.parametrize("mode", ["e5", "e5_hybrid"])
def test_missing_model_falls_back_once(tmp_path, monkeypatch, mode, caplog):
    factory = Mock(side_effect=ImportError("sensitive details"))
    monkeypatch.setattr("src.memory.e5_index.E5", factory)
    store = ChromaStore(tmp_path, rag_mode=mode)
    try:
        store.seed_baseline_controls()
        assert "A.8.13" in store.query_context_controls("copias de seguridad")[0]
        assert store.query_controls("calendario escolar") == []
        assert store.e5_status == "fallback"
        factory.assert_called_once()
        assert "sensitive details" not in caplog.text
    finally:
        store._client.close()


def test_failed_inference_falls_back_without_logging_query(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr("src.memory.e5_index.E5", Encoder)
    store = ChromaStore(tmp_path, rag_mode="e5")
    try:
        store.seed_baseline_controls()
        store.query_controls("respaldo")
        store._e5.model.encode = Mock(side_effect=RuntimeError("private words"))
        assert store.query_context_controls("private words copias de seguridad")
        assert store.e5_status == "fallback"
        assert "private words" not in caplog.text
    finally:
        store._client.close()


def test_bad_assets_rejected(tmp_path):
    (tmp_path / "model.onnx").write_bytes(b"bad")
    with pytest.raises(ValueError, match="Huella"):
        verified(tmp_path, "model.onnx")


def test_prefix_and_normalization():
    import numpy as np

    model = E5.__new__(E5)
    model.tokenizer = Mock()
    model.tokenizer.encode.return_value = Mock(ids=[1, 2], attention_mask=[1, 1], type_ids=[0, 0])
    model.session = Mock()
    model.session.run.return_value = [np.ones((1, 2, 384))]
    for passage, prefix in ((True, "passage: "), (False, "query: ")):
        vector = model.encode("texto", passage=passage)
        assert np.linalg.norm(vector) == pytest.approx(1)
        model.tokenizer.encode.assert_called_with(prefix + "texto")
    model.session.run.return_value = [np.zeros((1, 2, 384))]
    with pytest.raises(ValueError):
        model.encode("texto", passage=True)


def test_threshold_contrast_and_limit():
    assert semantic_controls([], 2) == []
    assert semantic_controls([("a", .86), ("b", .845), ("c", .8)], 3) == ["a", "b"]
    assert semantic_controls([("a", .9), ("b", .87)], 2) == ["a"]
    assert semantic_controls([("a", .82), ("b", .78)], 2) == []
    assert semantic_controls([("a", .82)] + [("x", .75)] * 4, 2) == ["a"]


def test_fusion_and_exact_reference():
    assert fuse_controls("datos", ["a", "b"], ["c", "b"], 2) == ["b", "a"]
    assert fuse_controls("A.99.99", [], ["a"], 1) == []
    assert fuse_controls("PR.AA-01", ["b"], ["a"], 2) == ["b"]


@pytest.mark.parametrize("profile,k", [("lite", 3), ("full", 6)])
def test_agent_limits(tmp_path, monkeypatch, profile, k):
    monkeypatch.setattr("src.memory.e5_index.E5", Encoder)
    store = ChromaStore(tmp_path, profile=load_profile(profile, environ={}), rag_mode="e5_hybrid")
    try:
        store.seed_baseline_controls()
        assert len(store.query_context_controls("monitoreo")) == k
        assert store.e5_status == "ready"
    finally:
        store._client.close()


@pytest.mark.parametrize("mode", ["e5", "e5_hybrid"])
def test_public_candidates_do_not_pad_context(tmp_path, monkeypatch, mode):
    monkeypatch.setattr("src.memory.e5_index.E5", Encoder)
    store = ChromaStore(tmp_path, profile=load_profile("lite", environ={}), rag_mode=mode)
    try:
        for doc in ("respaldo", "informe", "acta", "factura"):
            store.index_document("semantic_grc", doc, doc)
        candidates = store.query_controls("respaldo")
        assert len(candidates) == 3 and candidates[0] == "respaldo"
        assert store.query_context_controls("respaldo") == ["respaldo"]
    finally:
        store._client.close()
