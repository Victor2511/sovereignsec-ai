"""Contratos de entrenamiento v3 sin dependencia de los originales externos."""

from hashlib import sha256
import json

import pytest

np = pytest.importorskip("numpy")

from scripts import train_document_v3 as experiment
from src.intelligence.deep_learning.training.dataset import Example, encode, load_v2
from src.runtime.profile_manager import PROJECT_ROOT


def test_reject_active_directory_and_manifest_drift(tmp_path):
    with pytest.raises(ValueError, match="independiente"):
        experiment.run(PROJECT_ROOT)
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(ValueError, match="manifiesto"):
        experiment.prepare(tmp_path, PROJECT_ROOT / "data/manifests/documental_v3.json")


def test_grouped_interval_counts_changes():
    rows = [Example(str(i), "same", "informe", "Acta") for i in range(3)]
    predictions = [
        {"predicted": "informe", "v2": "contrato"},
        {"predicted": "contrato", "v2": "informe"},
        {"predicted": "informe", "v2": "informe"},
    ]
    result = experiment.paired(rows, predictions, "v2")
    assert result["corrected"] == result["lost"] == result["groups"] == 1
    assert result["bootstrap_95"] == [0, 0]


@pytest.mark.parametrize("f1,recall,baseline,expected", [
    (.9, .8, .7, True), (.84, .8, .7, False), (.9, .74, .7, False), (.9, .8, .89, False),
])
def test_classification_gates(f1, recall, baseline, expected):
    scores = {
        "calibrated": {"macro_f1": f1, "by_class": {"informe": {"recall": recall}}},
        "rules": {"macro_f1": .4}, "centroids": {"macro_f1": baseline},
    }
    assert all(experiment.criteria(scores).values()) == expected


def test_training_export_and_independent_calibration(tmp_path, monkeypatch):
    # La CI reconstruye una prueba pequeña con ejemplos versionados de las cuatro clases.
    config = PROJECT_ROOT / "config/models.yaml"
    before = config.read_bytes()
    splits = load_v2(PROJECT_ROOT / "data/datasets")
    splits["regression"] += splits["test"]
    splits["test"] = [
        Example(f"manual-test-{i}", f"group-{i}", label, f"Documento de ejemplo {label}")
        for i, label in enumerate(experiment.LABELS)
    ]
    data = {name: encode(rows) for name, rows in splits.items()}
    monkeypatch.setattr(experiment, "prepare", lambda *_: (splits, data))
    monkeypatch.setattr(experiment, "PARAMS", dict(experiment.PARAMS, epochs=3))
    result = experiment.run(tmp_path)
    assert config.read_bytes() == before
    assert result["passed"] == all(result["criteria"].values())
    assert not result["activation_recommended"]
    history = json.loads((tmp_path / "history.json").read_bytes())
    assert result["selected_epoch"] == np.argmin(history["validation_loss"]) + 1
    path = tmp_path / "models/exported/document-synthetic-v3.npz"
    assert result["sha256"] == sha256(path.read_bytes()).hexdigest()
    with np.load(tmp_path / "checkpoint-raw.npz") as raw, np.load(path) as scaled:
        x, y = data["calibration"]
        temperature = experiment.fit_temperature(experiment.logits(x, raw), y)
        assert temperature == pytest.approx(result["temperature"])
        for key in raw.files:
            factor = temperature if key in ("w3", "b3") else 1
            np.testing.assert_allclose(scaled[key] * factor, raw[key], rtol=1e-6)
    for split in ("test", "regression"):
        assert result[split]["raw"]["matrix"] == result[split]["calibrated"]["matrix"]
        for v in ("v1", "v2"):
            assert result["paired"][split][v]["gain"] == pytest.approx(
                result[split]["calibrated"]["accuracy"] - result[split][v]["accuracy"]
            )
