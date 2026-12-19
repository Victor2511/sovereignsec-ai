"""La CI verifica los controles de fase 24 sin red ni corpus local."""

from hashlib import sha256
import json

import pytest

np = pytest.importorskip("numpy")

from scripts import real_documents as corpus
from scripts import train_document_mixed as pilot
from src.intelligence.deep_learning.training.dataset import Example


def test_manifest():
    manifest = json.loads(corpus.MANIFEST.read_bytes())
    corpus.validate(manifest)
    report = json.loads((pilot.PROJECT_ROOT / "docs/evaluaciones/documental-v3-mixto.json").read_bytes())
    assert report["manifest_sha256"] == sha256(corpus.MANIFEST.read_text(encoding="utf8").encode()).hexdigest()
    assert report["activation_recommended"] is False
    assert len(report["decisions"]) == 12


@pytest.mark.parametrize("field,value", [
    ("split", "external"), ("id", "../file"), ("url", "https://example.org/"), ("label", "informe"),
])
def test_invalid_record(field, value):
    manifest = json.loads(corpus.MANIFEST.read_bytes())
    manifest["documents"][0][field] = value
    with pytest.raises(ValueError):
        corpus.validate(manifest)


def test_duplicate_or_changed_license():
    manifest = json.loads(corpus.MANIFEST.read_bytes())
    manifest["documents"].append(manifest["documents"][0])
    with pytest.raises(ValueError, match="Duplicado"):
        corpus.validate(manifest)
    manifest["license"] = "unknown"
    with pytest.raises(ValueError, match="Licencia"):
        corpus.validate(manifest)


def test_only_verified_body():
    text = "Un documento de ejemplo con palabras " * 40
    data = f"<p>{text}</p><main><h1>Etiqueta</h1><p>{text}</p></main>".encode()
    expected = " ".join(text.split()[:160])
    record = dict(id="test", url="demo", sha256=sha256(expected.encode()).hexdigest())
    assert corpus.extract(data, record) == expected
    with pytest.raises(ValueError, match="Extracto"):
        corpus.extract(data.replace(b"ejemplo", b"otro"), record)
    record.update(url="demo.pdf", raw_sha256="invalid")
    with pytest.raises(ValueError, match="PDF"):
        corpus.extract(data, record)


def test_windows_never_cross_folds():
    rows = [Example(str(i), str(i), label, " ".join(str(n) for n in range(160)))
            for i, label in enumerate(pilot.LABELS * 6)]
    seen = []
    for train, held in pilot.folds(rows):
        augmented = pilot.augment(train)
        assert len(augmented) == 100
        assert {r.group for r in augmented}.isdisjoint(r.group for r in held)
        assert {r.label for r in held} == set(pilot.LABELS)
        seen.extend(held)
    assert sorted(r.id for r in seen) == sorted(r.id for r in rows)


def test_balancing_and_duplicate_guard():
    x = np.zeros((5, 1024), dtype=np.float32)
    y = np.array([0, 0, 1, 2, 3])
    rows = [Example(label, label, label, "Texto de ejemplo " + label) for label in pilot.LABELS]
    held = [Example("extra", "extra", "contrato", "Otro texto distinto para probar")]
    data = {"train": (x, y)}
    variants, external = pilot.mixed_arrays(data, rows, held)
    assert np.bincount(variants["balanced"][1]).tolist() == [6] * 4
    assert len(external[1]) == 1
    with pytest.raises(ValueError, match="compartido"):
        pilot.mixed_arrays(data, rows, rows)
    with pytest.raises(ValueError, match="independiente"):
        pilot.run(pilot.PROJECT_ROOT)
