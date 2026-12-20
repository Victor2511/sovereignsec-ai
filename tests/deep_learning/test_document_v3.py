"""Pruebas locales del formato v3 sin descargar los originales."""

from hashlib import sha256
import json

import pytest

pytest.importorskip("numpy")

from scripts.build_document_v3 import Similarity, candidates, partition, redact
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.training.dataset import load_v3
from src.privacy.aegisdoc import AegisDoc


def test_spans_overlap_and_remaining_email():
    text = redact("nombre privado a@ejemplo.com", [{"start": 4, "end": 14}, {"start": 0, "end": 6}], AegisDoc())
    assert text.startswith("[DATO]") and "privado" not in text and "@" not in text


@pytest.mark.parametrize("spans", [[], [{"start": -1, "end": 2}], [{"start": 1, "end": 9}]])
def test_invalid_spans(spans):
    with pytest.raises(ValueError):
        redact("texto", spans, AegisDoc())


def test_ambiguous_labels_and_reserved_guides():
    for kind in ("Insurance Policy", "Regulatory Compliance Guide"):
        assert candidates({"document_type": kind}, "test", 1100, AegisDoc()) is None
    row = dict(document_type="Employment Contract", expanded_type="Modelo",
               generated_text="Texto reservado", pii_spans='[{"start":6,"end":15}]')
    a, b = (candidates(row, "train", i, AegisDoc()) for i in (0, 1))
    assert a["id"] != b["id"] and a["group"] == b["group"]
    assert partition(a["group"]) == partition(b["group"])


def test_similarity_masks_numeric_variants():
    index = Similarity()
    assert not index.duplicate("Informe de entrega para el ejercicio 2025")
    assert index.duplicate("INFORME de entrega para el ejercicio 2026")
    assert not index.duplicate("Detalle de movimientos y pagos")


@pytest.mark.parametrize("issue", ["hash", "group", "text", "reserved", None])
def test_loader_rejects_corruption_and_leaks(tmp_path, issue):
    files = {}
    for split in ("train", "validation", "calibration", "test", "regression"):
        rows = [dict(id=split + label, group=split, label=label, text=f"{split} {label}") for label in LABELS]
        if split == "validation":
            if issue == "group":
                rows[0]["group"] = "train"
            if issue == "text":
                rows[0]["text"] = " TRAIN  " + LABELS[0]
            if issue == "reserved":
                rows[0]["id"] = "gretel-test-1"
        data = "\n".join(json.dumps(row) for row in rows).encode()
        files[split] = dict(size=len(rows), sha256=sha256(data).hexdigest())
        (tmp_path / f"{split}.jsonl").write_bytes(data)
    (tmp_path / "manifest.json").write_text(json.dumps({"version": 3, "files": files}))
    if issue == "hash":
        (tmp_path / "train.jsonl").write_bytes(b"")
    if issue:
        with pytest.raises(ValueError):
            load_v3(tmp_path)
    else:
        assert len(load_v3(tmp_path)["test"]) == 4
