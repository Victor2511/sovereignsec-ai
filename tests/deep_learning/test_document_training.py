"""Controles del corpus, las métricas y el ciclo de entrenamiento aislado."""

from hashlib import sha256
import json
import shutil

import pytest

np = pytest.importorskip("numpy")

from scripts.train_document import run
from src.intelligence.deep_learning.architectures.document_classifier import LABELS, SHAPES
from src.intelligence.deep_learning.evaluation.metrics import metrics
from src.intelligence.deep_learning.training.dataset import load_dataset
from src.intelligence.deep_learning.training.trainer import forward, gradients, train
from src.runtime.profile_manager import PROJECT_ROOT

DATASET = PROJECT_ROOT / "data/datasets/documental_v1"


def test_balanced_disjoint_corpus():
    splits = load_dataset(DATASET)
    texts = set()
    for name, size in (("train", 768), ("validation", 80), ("test", 48)):
        rows = splits[name]
        assert len({row.id for row in rows}) == len(rows) == size
        assert all(sum(r.label == label for r in rows) == size // 4 for label in LABELS)
        assert all("{tema}" not in row.text for row in rows)
        texts.update(row.text for row in rows)
    assert len(texts) == 896


@pytest.mark.parametrize("field", ["topics", "examples"])
def test_dataset_rejects_reused_sources(tmp_path, field):
    copy = shutil.copytree(DATASET, tmp_path / "corpus")
    original = json.loads((copy / "train.json").read_text(encoding="utf-8"))
    path = copy / "validation.json"
    validation = json.loads(path.read_text(encoding="utf-8"))
    validation[field] = original[field]
    path.write_text(json.dumps(validation), encoding="utf-8")
    with pytest.raises(ValueError):
        load_dataset(copy)


def test_confusion_matrix_and_zero_predictions():
    result = metrics([0, 0, 1, 2, 3], [0, 1, 1, 2, 2])
    assert result["matrix"][0] == [1, 1, 0, 0]
    assert result["accuracy"] == pytest.approx(3 / 5)
    assert result["by_class"]["politica"]["recall"] == 0.5
    assert result["by_class"]["contrato"]["precision"] == 0.5
    assert result["by_class"]["informe"]["precision"] == 0
    assert result["macro_f1"] == pytest.approx(0.5)


def test_gradients_agree_with_finite_differences():
    rng = np.random.default_rng(19)
    weights = {name: rng.normal(0.1, 0.02, shape) for name, shape in SHAPES.items()}
    x = rng.random((3, 1024)) / 1024
    y = np.array([0, 1, 3])
    analytic = gradients(x, y, weights)

    def loss():
        return -np.log(forward(x, weights)[2][np.arange(3), y]).mean()

    for name, tensor in weights.items():
        point = np.unravel_index(np.abs(analytic[name]).argmax(), tensor.shape)
        old = tensor[point]
        tensor[point] = old + 1e-5
        plus = loss()
        tensor[point] = old - 1e-5
        minus = loss()
        tensor[point] = old
        assert analytic[name][point] == pytest.approx((plus - minus) / 2e-5, abs=1e-8)


def test_validation_selects_checkpoint_and_stops():
    x = np.eye(4, 1024, dtype=np.float32)
    data = x, np.arange(4)
    weights, trace = train(data, data, epochs=8, patience=2, learning_rate=0)
    assert trace["selected_epoch"] == 1 and len(trace["validation_loss"]) == 3
    assert all(weights[key].shape == shape for key, shape in SHAPES.items())


def test_isolated_export_and_evaluation(tmp_path):
    original = (PROJECT_ROOT / "config/models.yaml").read_bytes()
    report = run(tmp_path)
    artifact = tmp_path / "models/exported/document-synthetic-v1.npz"
    assert sha256(artifact.read_bytes()).hexdigest() == report["sha256"]
    assert (PROJECT_ROOT / "config/models.yaml").read_bytes() == original
    history = json.loads((tmp_path / "history.json").read_text(encoding="utf-8"))
    losses = history["validation_loss"]
    assert report["selected_epoch"] == losses.index(min(losses)) + 1
    assert set(report["test"]) == {"mlp", "centroids", "rules"}
    assert sum(map(sum, report["test"]["mlp"]["matrix"])) == 48
    assert report["passed"] == all(report["criteria"].values())
