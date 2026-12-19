"""Medidas de recuperación en colecciones temporales, sin inferencia externa."""

from unittest.mock import Mock

import pytest

from scripts.evaluate_rag import benchmark, metrics
from src.intelligence.embeddings.lexical import lexical_vector
from src.intelligence.rag import retrieve_controls
from src.intelligence.rag.ranking import rank_controls
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import load_profile


def test_sparse_features_keep_identifiers_and_normalize_accents():
    assert lexical_vector("POLÍTICAS de IA") == lexical_vector("politica IA")
    assert lexical_vector("Credenciales de usuarios") == lexical_vector("credencial usuario")
    assert lexical_vector("A.5.15 PR.AA-01") == {"a.5.15": 1, "pr.aa-01": 1}


@pytest.mark.parametrize("query", ["", "!!!", "de la", "ISO 27001 A.99.99", "Calendario escolar"])
def test_abstention(query):
    assert rank_controls(query, ["ISO 27001 A.5.15 | Control de acceso"], 3) == []


def test_rank_has_stable_ties_and_context_prunes_padding():
    docs = ["Cuentas de usuario", "Usuarios y cuentas", "Otra referencia"]
    assert rank_controls("cuentas", docs, 3) == docs
    assert rank_controls("cuentas", docs, 3, relevant_only=True) == docs[:2]


def test_mode_can_be_reverted_without_reindexing(tmp_path, monkeypatch):
    monkeypatch.delenv("RAG_MODE", raising=False)
    monkeypatch.setattr("src.memory.chroma_store.load_environment", lambda: {})
    store = ChromaStore(tmp_path)
    store.seed_baseline_controls()
    query = "Calendario escolar"
    original = set(store.query_documents("semantic_grc", query, limit=32))
    assert len(original) == 14 and store.query_controls(query)
    first = store.query_controls("copias de seguridad")[0]
    store._client.close()
    monkeypatch.setattr("src.memory.chroma_store.load_environment", lambda: {"RAG_MODE": "hybrid"})
    hybrid = ChromaStore(tmp_path)
    assert hybrid.query_controls(query) == []
    assert "A.8.13" in hybrid.query_controls("copias de seguridad")[0]
    hybrid._client.close()
    legacy = ChromaStore(tmp_path, rag_mode="legacy")
    assert legacy.query_controls(query)
    assert legacy.query_controls("copias de seguridad")[0] == first
    assert set(legacy.query_documents("semantic_grc", query, limit=32)) == original
    legacy._client.close()


def test_unknown_mode_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("RAG_MODE", "incorrecto")
    with pytest.raises(ValueError, match="RAG_MODE"):
        ChromaStore(tmp_path)


def test_sanitization_before_both_representations(tmp_path, monkeypatch):
    store = ChromaStore(tmp_path, profile=load_profile("lite", environ={}), rag_mode="hybrid")
    search = Mock(return_value=["Acta de contacto"])
    monkeypatch.setattr(store, "_search", search)
    rank = Mock(wraps=rank_controls)
    monkeypatch.setattr("src.memory.chroma_store.rank_controls", rank)
    retrieve_controls(store, "Contacto user@example.test", aegisdoc=AegisDoc(), top_k=3)
    assert rank.call_args.args[0] == search.call_args.args[1] == "Contacto [REDACTED_EMAIL]"
    assert search.call_args.args[2] == 32
    store._client.close()


def test_metrics_score_partial_hits_and_no_answer_separately():
    rows = [
        dict(expected=["a", "b"], returned=["c", "b"], visible=[]),
        dict(expected=["a"], returned=[], visible=[]),
        dict(expected=[], returned=[], visible=[]),
    ]
    assert metrics(rows) == dict(top1=0, mrr=.25, recall=.25, precision=.25, prompt_recall=0,
                                 abstention=1, false_abstention=.5)


def test_catalog_benchmark_and_limits():
    report = benchmark()
    assert report["controls"] == 14 and report["queries"] == 58
    for name, k in (("lite", 3), ("full", 6)):
        hybrid = report[name]["hybrid"]
        assert hybrid["k"] == k
        assert all(len(row["returned"]) <= k for row in hybrid["rows"])
        assert hybrid["metrics"]["prompt_recall"] >= .9
        assert hybrid["metrics"]["top1"] >= .9
        assert hybrid["metrics"]["abstention"] >= .9
        assert hybrid["metrics"]["precision"] >= .8
        assert report[name]["legacy"]["metrics"]["abstention"] == 0
