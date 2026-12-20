"""Separación del corpus, calibración y compatibilidad del experimento v2."""

from hashlib import sha256
import json
import shutil

import pytest

np = pytest.importorskip("numpy")

from scripts.train_document_v2 import run
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.evaluation.calibration import fit_temperature, reliability, scale_output
from src.intelligence.deep_learning.training.dataset import load_v2
from src.runtime.profile_manager import PROJECT_ROOT

DATA = PROJECT_ROOT / "data/datasets"


def test_balanced_splits_and_frozen_regression():
    splits = load_v2(DATA)
    sizes = {"train": 1408, "validation": 176, "calibration": 64, "test": 80, "regression": 48}
    assert {k: len(v) for k, v in splits.items()} == sizes
    groups = set()
    for name, rows in splits.items():
        assert all(sum(row.label == label for row in rows) == sizes[name] // 4 for label in LABELS)
        current = {row.group for row in rows}
        assert groups.isdisjoint(current)
        groups.update(current)
    assert all(r.id.startswith("v1-test-") for r in splits["regression"])
    assert all(r.id.startswith("v2-") for k in ("test", "calibration") for r in splits[k])


def test_no_recycling_of_old_test_for_calibration(tmp_path):
    root = shutil.copytree(DATA / "documental_v2", tmp_path / "documental_v2")
    shutil.copytree(DATA / "documental_v1", tmp_path / "documental_v1")
    shutil.copy(DATA / "documental_v1/test.json", root / "calibration.json")
    with pytest.raises(ValueError, match="duplicada"):
        load_v2(tmp_path)


def test_uniform_scores_and_empty_bins():
    z = np.zeros((4, 4))
    y = np.arange(4)
    assert fit_temperature(z, y) == 1
    report = reliability(z, y)
    assert report["nll"] == pytest.approx(np.log(4))
    assert report["brier"] == pytest.approx(.75)
    assert report["ece"] == 0
    assert len(report["bins"]) == 1


def test_overconfidence_reduced_without_changing_labels():
    z = np.tile([12., 0., 0., 0.], (4, 1))
    y = np.array([0, 1, 0, 0])
    t = fit_temperature(z, y)
    assert 1 < t <= 10
    assert reliability(z / t, y)["nll"] < reliability(z, y)["nll"]
    assert np.array_equal(z.argmax(axis=1), (z / t).argmax(axis=1))


@pytest.mark.parametrize("value", [0, -1, np.nan, np.inf])
def test_invalid_temperature(value):
    with pytest.raises(ValueError):
        scale_output({}, value)


@pytest.mark.parametrize("z,y", [([[np.nan, 1, 2, 3]], [0]), ([[1, 2, 3, 4]], [4]), ([], [])])
def test_reject_invalid_calibration_data(z, y):
    with pytest.raises(ValueError):
        fit_temperature(z, y)


def test_roundtrip_and_isolation(tmp_path):
    config = PROJECT_ROOT / "config/models.yaml"
    original = config.read_bytes()
    with pytest.raises(ValueError):
        run(PROJECT_ROOT)
    report = run(tmp_path)
    assert config.read_bytes() == original
    assert report["synthetic_only"]
    assert report["passed"] == all(report["criteria"].values())
    assert report["calibration"]["calibrated"]["nll"] <= report["calibration"]["raw"]["nll"] + 1e-6
    history = json.loads((tmp_path / "history.json").read_text(encoding="utf-8"))
    assert report["selected_epoch"] == np.argmin(history["validation_loss"]) + 1
    model = tmp_path / "models/exported/document-synthetic-v2.npz"
    assert sha256(model.read_bytes()).hexdigest() == report["sha256"]
    with np.load(model) as scaled, np.load(tmp_path / "checkpoint-raw.npz") as raw:
        for key in raw.files:
            factor = report["temperature"] if key in ("w3", "b3") else 1
            np.testing.assert_allclose(scaled[key] * factor, raw[key], rtol=1e-6)
    for name in ("test", "regression"):
        scores = report[name]
        assert scores["calibrated"]["matrix"] == scores["raw"]["matrix"]
        assert sum(b["count"] for b in scores["calibrated"]["bins"]) == report["dataset"][name]["size"]
    assert report["paired_accuracy_vs_v1"]["gain"] == pytest.approx(
        report["test"]["calibrated"]["accuracy"] - report["test"]["v1"]["accuracy"]
    )
