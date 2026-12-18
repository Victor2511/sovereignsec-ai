"""Red de prueba con pesos sintéticos temporales. No se aprende de documentos."""

import builtins
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from src.intelligence.deep_learning import DocumentClassifier
from src.intelligence.deep_learning.inference import MAX_DOCUMENT_BYTES
from src.intelligence.embeddings import embed
from src.runtime.profile_manager import load_profile


def configure(root, *, enabled=True, version="test", digest="0" * 64):
    path = root / "config/models.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump({"document_classifier": {
        "architecture": "document_mlp_v1", "enabled": enabled, "version": version, "sha256": digest,
    }}), encoding="utf-8")


def synthetic_model(root, *, invalid=None):
    np = pytest.importorskip("numpy")
    # Dos entradas ortogonales producen dos clases diferentes tras ambas ReLU.
    weights = {k: np.zeros(shape, dtype=np.float32) for k, shape in {
        "w1": (1024, 64), "b1": (64,), "w2": (64, 32), "b2": (32,), "w3": (32, 4), "b3": (4,),
    }.items()}
    for i, token in enumerate(("acta", "acuerdo")):
        weights["w1"][:, i] = embed(token)
        weights["w2"][i, i] = 2
        weights["w3"][i, i] = 2
    if invalid == "shape":
        weights["b3"] = np.zeros(3, dtype=np.float32)
    elif invalid == "nan":
        weights["w2"][0, 0] = np.nan
    elif invalid == "object":
        weights["b1"] = np.array([None], dtype=object)
    elif invalid == "missing":
        del weights["w1"]
    path = root / "models/exported/document-test.npz"
    path.parent.mkdir(parents=True)
    np.savez(path, **weights)
    configure(root, digest=sha256(path.read_bytes()).hexdigest())
    return path


@pytest.fixture
def full():
    return load_profile("full", environ={})


def test_disabled_without_importing_numpy_or_reading_document():
    script = """
import sys
sys.modules["numpy"] = None
from src.intelligence.deep_learning import DocumentClassifier
from src.runtime.profile_manager import load_profile
for name, expected in (("lite", "profile_disabled"), ("full", "disabled")):
    classifier = DocumentClassifier(load_profile(name, environ={}))
    assert classifier.status == expected
    assert classifier.classify("Texto local").label is None
assert "src.intelligence.deep_learning.architectures.document_classifier" not in sys.modules
"""
    subprocess.run([sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[2],
                   timeout=20, check=True)


def test_profile_gate_precedes_config(tmp_path, full):
    for profile in (load_profile("lite", environ={}), full.model_copy(update={"enable_deep_classifiers": False})):
        assert DocumentClassifier(profile, root=tmp_path).status == "profile_disabled"


@pytest.mark.parametrize("version", ["../invalid", "", None])
def test_incomplete_or_unsafe_configuration(tmp_path, full, version):
    configure(tmp_path, version=version)
    assert DocumentClassifier(full, root=tmp_path).status == "invalid_config"


def test_missing_configuration_or_model(tmp_path, full):
    assert DocumentClassifier(full, root=tmp_path).status == "invalid_config"
    configure(tmp_path)
    result = DocumentClassifier(full, root=tmp_path).classify("Acta")
    assert result.status == "missing_model" and result.label is None and result.score is None


@pytest.mark.parametrize("invalid", ["shape", "nan", "missing", "object"])
def test_invalid_tensors_are_rejected(tmp_path, full, invalid):
    synthetic_model(tmp_path, invalid=invalid)
    assert DocumentClassifier(full, root=tmp_path).status == "invalid_model"


def test_invalid_digest_and_corrupt_archive(tmp_path, full):
    path = synthetic_model(tmp_path)
    path.write_bytes(b"invalid")
    assert DocumentClassifier(full, root=tmp_path).status == "invalid_model"
    configure(tmp_path, digest=sha256(path.read_bytes()).hexdigest())
    assert DocumentClassifier(full, root=tmp_path).status == "invalid_model"


def test_missing_optional_backend_returns_status(tmp_path, full, monkeypatch):
    synthetic_model(tmp_path)
    original = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name.endswith("architectures.document_classifier"):
            raise ImportError("optional")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    assert DocumentClassifier(full, root=tmp_path).status == "missing_dependency"


def test_cpu_inference_and_invalid_inputs(tmp_path, full):
    synthetic_model(tmp_path)
    classifier = DocumentClassifier(full, root=tmp_path)
    assert classifier.status == "ready" and classifier.version == "test"
    first = classifier.classify("acta")
    assert first.status == "ok" and first.label == "politica"
    assert first.score == pytest.approx(1 / (1 + 3 * 2.718281828 ** -4))
    assert classifier.classify("acuerdo").label == "contrato"
    for value in (" ", "...", "á" * (MAX_DOCUMENT_BYTES // 2 + 1)):
        assert classifier.classify(value).status == "invalid_input"


def test_redaction_precedes_embedding(tmp_path, full, monkeypatch):
    synthetic_model(tmp_path)
    seen = []

    def capture(text):
        seen.append(text)
        return embed(text)

    monkeypatch.setattr("src.intelligence.deep_learning.inference.embed", capture)
    result = DocumentClassifier(full, root=tmp_path).classify("Contacto: persona@example.test")
    assert seen == ["Contacto: [REDACTED_EMAIL]"]
    assert "persona@example.test" not in repr(result)


def test_cli_status_and_explicit_file(tmp_path, capsys, monkeypatch):
    from src.main import main

    synthetic_model(tmp_path)
    monkeypatch.setattr("src.intelligence.deep_learning.DocumentClassifier",
                        lambda profile: DocumentClassifier(profile, root=tmp_path))
    args = ["classify-document", "--profile", "full"]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "ready", "version": "test"}
    path = tmp_path / "text.txt"
    args.extend(["--file", str(path)])
    for data in (b"\xff", b"x" * (MAX_DOCUMENT_BYTES + 1)):
        path.write_bytes(data)
        assert main(args) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "invalid_input"
    path.write_text("acuerdo", encoding="utf-8")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["label"] == "contrato"
