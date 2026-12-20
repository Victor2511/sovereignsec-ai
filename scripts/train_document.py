"""Piloto sintético reproducible. No modifica config/models.yaml ni los datos del MVP."""

import os

if __name__ == "__main__":
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = "1"

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import yaml

from src.intelligence.deep_learning import DocumentClassifier
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.evaluation.metrics import centroid_predictions, metrics, rules
from src.intelligence.deep_learning.training.dataset import encode, load_dataset
from src.intelligence.deep_learning.training.trainer import forward, train
from src.runtime.profile_manager import PROJECT_ROOT, load_profile

VERSION = "synthetic-v1"
PARAMS = {"seed": 42, "epochs": 80, "patience": 10, "learning_rate": 0.003}


def write_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def run(output: Path):
    splits = load_dataset(PROJECT_ROOT / "data/datasets/documental_v1")
    dataset = output / "dataset"
    dataset.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name, rows in splits.items():
        data = "".join(json.dumps(asdict(row), ensure_ascii=False) + "\n" for row in rows).encode()
        (dataset / f"{name}.jsonl").write_bytes(data)
        manifest[name] = {"size": len(rows), "groups": len({r.group for r in rows}), "sha256": sha256(data).hexdigest()}

    training = encode(splits["train"])
    validation = encode(splits["validation"])
    weights, trace = train(training, validation, **PARAMS)
    write_json(output / "history.json", trace)
    path = output / f"models/exported/document-{VERSION}.npz"
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(path, **weights)
    digest = sha256(path.read_bytes()).hexdigest()
    # Solo el registro aislado del experimento se activa para comprobar el artefacto exportado.
    config = {"document_classifier": {
        "enabled": True, "architecture": "document_mlp_v1", "version": VERSION, "sha256": digest,
    }}
    (output / "config").mkdir(exist_ok=True)
    (output / "config/models.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    classifier = DocumentClassifier(load_profile("full", environ={}), root=output)
    if classifier.status != "ready":
        raise ValueError(f"No se pudo reabrir el modelo: {classifier.status}")

    rows = splits["test"]
    x, y = encode(rows)
    predictions, timings = [], []
    for row in rows:
        start = perf_counter()
        result = classifier.classify(row.text)
        timings.append((perf_counter() - start) * 1000)
        if result.status != "ok":
            raise ValueError(f"Error en {row.id}: {result.status}")
        predictions.append({"id": row.id, "actual": row.label, "predicted": result.label, "score": result.score})
    guesses = [LABELS.index(p["predicted"]) for p in predictions]
    if not np.array_equal(guesses, forward(x, weights)[2].argmax(axis=1)):
        raise ValueError("La inferencia publicada difiere de la red entrenada.")
    write_json(output / "predictions.json", predictions)
    scores = {
        "rules": metrics(y, [rules(row.text) for row in rows]),
        "centroids": metrics(y, centroid_predictions(training, x)),
        "mlp": metrics(y, guesses),
    }
    mlp = scores["mlp"]
    best_base = max(scores[name]["macro_f1"] for name in ("rules", "centroids"))
    criteria = {
        "macro_f1_ge_0.85": mlp["macro_f1"] >= 0.85,
        "min_recall_ge_0.75": min(v["recall"] for v in mlp["by_class"].values()) >= 0.75,
        "gain_ge_0.02": mlp["macro_f1"] - best_base >= 0.02,
    }
    report = {
        "version": VERSION, "numpy": np.__version__, "labels": LABELS, "dataset": manifest,
        "parameters": PARAMS, "selected_epoch": trace["selected_epoch"],
        "epochs_run": len(trace["validation_loss"]), "sha256": digest, "bytes": path.stat().st_size,
        "validation": metrics(validation[1], forward(validation[0], weights)[2].argmax(axis=1)),
        "test": scores, "criteria": criteria, "passed": all(criteria.values()),
        "errors": [p for p in predictions if p["actual"] != p["predicted"]],
        "latency_ms": {"median": float(np.median(timings)), "p95": float(np.percentile(timings, 95))},
    }
    write_json(output / "metrics.json", report)
    return report


if __name__ == "__main__":
    report = run(PROJECT_ROOT / "outputs/documental_v1")
    print(json.dumps({name: values["macro_f1"] for name, values in report["test"].items()}))
    print("Criterios del piloto:", report["passed"])
