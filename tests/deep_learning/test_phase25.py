"""Controles del experimento sin red, modelos ni corpus local."""

from hashlib import sha256
import json

import pytest

np = pytest.importorskip("numpy")

from scripts import corpus_phase25 as corpus
from scripts import evaluate_phase25 as bench


def read_manifest():
    return json.loads(corpus.MANIFEST.read_bytes())


def test_frozen_corpus_and_holdouts():
    manifest = read_manifest()
    corpus.validate(manifest)
    docs = manifest["documents"]
    assert len(docs) == 200
    train = {d["source"] for d in docs if d["split"] == "train"}
    external = {d["source"] for d in docs if d["split"] == "external"}
    assert train.isdisjoint(external)
    report = json.loads((bench.PROJECT_ROOT / "docs/evaluaciones/documental-fase25.json").read_bytes())
    assert report["manifest_sha256"] == sha256(corpus.MANIFEST.read_text(encoding="utf8").encode()).hexdigest()
    assert report["activation_recommended"] is False
    assert report["models"] == bench.MODELS
    decisions = {d["id"]: d for d in report["decisions"]}
    assert len(decisions) == len(report["decisions"]) == 88
    assert set(decisions) == {d["id"] for d in docs if d["split"] != "train"}
    for split in ("spanish", "external"):
        held = [d for d in docs if d["split"] == split]
        for model, scores in report[split].items():
            actual = [bench.LABELS.index(d["label"]) for d in held]
            pred = [bench.LABELS.index(decisions[d["id"]][model]) for d in held]
            assert bench.metrics(actual, pred) == scores


@pytest.mark.parametrize("field,value", [
    ("id", "../outside"), ("lang", "es"), ("label", "contrato"), ("url", "https://example.org"),
])
def test_reject_invalid_record(field, value):
    manifest = read_manifest()
    manifest["documents"][-1][field] = value
    with pytest.raises(ValueError):
        corpus.validate(manifest)


def test_reject_license_change_and_repeated_content():
    manifest = read_manifest()
    manifest["sources"]["ine"]["license"] = "unknown"
    with pytest.raises(ValueError, match="licencia"):
        corpus.validate(manifest)
    manifest = read_manifest()
    manifest["documents"][-1]["sha256"] = manifest["documents"][0]["sha256"]
    with pytest.raises(ValueError, match="Duplicado"):
        corpus.validate(manifest)


def test_similar_templates_cannot_cross_splits():
    first = corpus.Example("first", "one", "politica", "todos los documentos de prueba tienen texto")
    last = corpus.Example("last", "two", "politica", first.text.upper() + " adicional")
    corpus.verify_overlap({"train": [first, last]})
    with pytest.raises(ValueError, match="Solapamiento"):
        corpus.verify_overlap({"train": [first], "external": [last]})


def test_extract_body_without_page_title():
    data = b"<main><h1>Title</h1><li>First <span>clause</span></li><li>Second clause</li></main>"
    text = corpus.excerpt(data, {"source": "commonpaper"})
    assert text == "First clause Second clause"


def test_held_out_labels_cannot_change_centroids():
    x = np.vstack((np.eye(4), np.eye(4)))
    labels = np.arange(4)
    for held in (labels, labels[::-1]):
        assert np.array_equal(bench.compare(x, np.concatenate((labels, held)), 4), labels)


@pytest.mark.parametrize("value", [0, np.nan, np.inf])
def test_reject_invalid_vectors(value):
    with pytest.raises(ValueError):
        bench.normalize(np.array([[value]]))


def test_offline_assets_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    monkeypatch.setattr(bench, "fetch", lambda *_: pytest.fail("Descarga inesperada"))
    folder = tmp_path / bench.MODELS["e5"]["folder"]
    folder.mkdir()
    (folder / "model.onnx").write_bytes(b"invalid")
    with pytest.raises(ValueError, match="Huella"):
        bench.assets(bench.MODELS["e5"], False)


def test_export_uses_sanitized_text_and_keeps_split_order(tmp_path, monkeypatch):
    monkeypatch.setattr(bench, "ROOT", tmp_path)
    splits = {key: [corpus.Example(key, "origin", "politica", "original")]
              for key in ("train", "spanish", "external")}
    bench.save_corpus(splits, ["a", "b", "c"])
    for key, value in zip(splits, "abc", strict=True):
        record = json.loads((tmp_path / "corpus" / f"{key}.jsonl").read_bytes())
        assert record == {"id": key, "text": value, "label": "politica"}
