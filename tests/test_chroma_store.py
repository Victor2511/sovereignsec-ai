"""Pruebas con ChromaDB persistente en un directorio temporal."""

import json
import subprocess
import sys
from pathlib import Path

import chromadb
import pytest
from chromadb.config import Settings

from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import load_profile

COLLECTIONS = ("semantic_grc", "episodic_findings", "procedural_playbooks")


@pytest.fixture
def store(tmp_path):
    return ChromaStore(tmp_path, profile=load_profile("lite", environ={}))


def test_collections_are_isolated_and_persist(tmp_path, store):
    for collection in COLLECTIONS:
        store.index_document(collection, "shared-id", f"Documento de {collection}")

    assert (tmp_path / "chroma.sqlite3").is_file()
    script = """
import json
import sys
from src.memory.chroma_store import ChromaStore
from src.runtime.profile_manager import load_profile

store = ChromaStore(sys.argv[1], profile=load_profile("lite", environ={}))
print(json.dumps([store.query_documents(name, "Documento", limit=10) for name in sys.argv[2:]]))
"""
    response = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path), *COLLECTIONS],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert json.loads(response.stdout) == [[f"Documento de {collection}"] for collection in COLLECTIONS]


@pytest.mark.parametrize("collection", COLLECTIONS)
def test_chroma_receives_only_redacted_text_and_no_raw_id(tmp_path, store, collection):
    raw_id = "identificador@example.test"
    raw_text = "Contacto: usuaria@example.test, host 10.1.2.3, api_key='valor-sintetico'"
    store.index_document(collection, raw_id, raw_text)

    client = chromadb.PersistentClient(
        path=str(tmp_path),
        settings=Settings(anonymized_telemetry=False, chroma_otel_granularity="none"),
    )
    persisted = client.get_collection(collection, embedding_function=None).get()
    assert persisted["documents"] == [
        "Contacto: [REDACTED_EMAIL], host [REDACTED_INTERNAL_IP], [REDACTED_SECRET]"
    ]
    assert persisted["ids"][0] != raw_id
    sqlite_contents = (tmp_path / "chroma.sqlite3").read_bytes()
    for private_value in (raw_id, "usuaria@example.test", "10.1.2.3", "valor-sintetico"):
        assert private_value.encode("utf-8") not in sqlite_contents


def test_sanitization_failure_prevents_indexing(store, monkeypatch):
    def reject(self, text, *, sensitivity):
        raise ValueError("saneamiento fallido")

    with monkeypatch.context() as patch:
        patch.setattr(AegisDoc, "sanitize", reject)
        with pytest.raises(ValueError, match="saneamiento fallido"):
            store.index_document("episodic_findings", "example-id", "Contenido de prueba")

    assert store.query_documents("episodic_findings", "Contenido") == []


def test_finding_contract_resanitizes_evidence(store):
    store.index_finding({
        "id": "test-finding",
        "agent": "blue_team",
        "category": "blue_team",
        "severity": "medium",
        "title": "Revisión de registros",
        "description": "Exposición de información",
        "evidence_sanitized": "Contacto: responsable@example.test",
        "remediation": "Revisar el registro de accesos",
        "frameworks": ["NIST CSF 2.0"],
    })

    evidence, = store.query_documents("episodic_findings", "evidencia")
    assert "Contacto: [REDACTED_EMAIL]" in evidence
    assert "responsable@example.test" not in evidence


@pytest.mark.parametrize(("name", "expected"), [("full", 6), ("lite", 3)])
def test_query_controls_respects_profile_and_ranks_relevant_controls(tmp_path, name, expected):
    profile = load_profile(name, environ={})
    store = ChromaStore(tmp_path, profile=profile)
    assert store.query_controls("copias de seguridad") == []
    store.seed_baseline_controls()
    store.seed_baseline_controls()

    results = store.query_controls("copias de seguridad respaldos")
    assert len(results) == expected
    assert results[0].startswith("ISO/IEC 27001:2022 A.8.13")
    assert len(set(results)) == expected
    assert store.query_documents("procedural_playbooks", "copias") == []


def test_uses_configured_persistence_path_and_loads_baseline_frameworks(tmp_path, monkeypatch):
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path))
    store = ChromaStore(profile=load_profile("lite", environ={}))
    store.seed_baseline_controls()

    assert (tmp_path / "chroma.sqlite3").is_file()
    baseline = store.query_documents("semantic_grc", "seguridad", limit=30)
    assert len(baseline) == len(set(baseline))
    for framework in (
        "ISO/IEC 27001:2022", "ISO/IEC 42001:2023", "NIST CSF 2.0", "OWASP Top 10:2025",
        "OWASP LLM Top 10:2025",
    ):
        assert any(control.startswith(framework) for control in baseline)
