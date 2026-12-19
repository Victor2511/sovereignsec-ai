"""Entrenamiento, calibración y comparación reproducibles sin activar el MVP."""

import os

if __name__ == "__main__":
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = "1"

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path

import numpy as np
import yaml

from scripts.train_document import PARAMS, write_json
from src.intelligence.deep_learning import DocumentClassifier
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.evaluation.calibration import fit_temperature, reliability, scale_output
from src.intelligence.deep_learning.evaluation.metrics import centroid_predictions, metrics, rules
from src.intelligence.deep_learning.training.dataset import encode, load_v2
from src.intelligence.deep_learning.training.trainer import forward, train
from src.runtime.profile_manager import PROJECT_ROOT, load_profile

VERSION = "synthetic-v2"


def prepare(output):
    splits = load_v2(PROJECT_ROOT / "data/datasets")
    dataset = output / "dataset"
    dataset.mkdir(parents=True, exist_ok=True)
    seen = set()
    manifest, arrays = {}, {}
    for name, rows in splits.items():
        x, y = encode(rows)
        for vector in x:
            key = vector.tobytes()
            if not vector.any() or key in seen:
                raise ValueError("Vector vacío o repetido tras el saneamiento.")
            seen.add(key)
        arrays[name] = x, y
        content = "".join(json.dumps(asdict(r), ensure_ascii=False) + "\n" for r in rows).encode()
        (dataset / f"{name}.jsonl").write_bytes(content)
        manifest[name] = {
            "size": len(rows), "groups": len({row.group for row in rows}),
            "counts": dict(zip(LABELS, np.bincount(y).tolist(), strict=True)),
            "sha256": sha256(content).hexdigest(),
        }
    return splits, arrays, manifest


def logits(x, weights):
    hidden = forward(x, weights)[1]
    return hidden @ weights["w3"] + weights["b3"]


def export(output, weights, *, version=VERSION):
    if version not in (VERSION, "synthetic-v3", "mixed-v3"):
        raise ValueError("Versión de exportación desconocida.")
    path = output / f"models/exported/document-{version}.npz"
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(path, **weights)
    digest = sha256(path.read_bytes()).hexdigest()
    config = {"document_classifier": {
        "enabled": True, "architecture": "document_mlp_v1", "version": version, "sha256": digest,
    }}
    (output / "config").mkdir(exist_ok=True)
    (output / "config/models.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    classifier = DocumentClassifier(load_profile("full", environ={}), root=output)
    if classifier.status != "ready":
        raise ValueError("Error al cargar los pesos calibrados.")
    return classifier, digest, path.stat().st_size


def evaluate(rows, data, training, models, classifier, *, reference="v1"):
    x, y = data
    scores = {
        "rules": metrics(y, [rules(r.text) for r in rows]),
        "centroids": metrics(y, centroid_predictions(training, x)),
    }
    for name, weights in models.items():
        z = logits(x, weights)
        scores[name] = {**metrics(y, z.argmax(axis=1)), **reliability(z, y)}

    before = forward(x, models["raw"])[2]
    after = forward(x, models["calibrated"])[2]
    legacy = forward(x, models[reference])[2].argmax(axis=1)
    predictions = []
    for row, old, original, calibrated in zip(rows, legacy, before, after, strict=True):
        result = classifier.classify(row.text)
        if (result.status != "ok" or result.label != LABELS[original.argmax()]
                or result.label != LABELS[calibrated.argmax()]
                or not np.isclose(result.score, calibrated.max(), atol=1e-6, rtol=1e-5)):
            raise ValueError(f"La exportación cambió la decisión o puntuación de {row.id}.")
        predictions.append({"id": row.id, "actual": row.label, reference: LABELS[old],
                            "predicted": result.label, "raw_score": float(original.max()),
                            "score": float(result.score)})
    return scores, predictions


def paired_accuracy(rows):
    """Intervalo descriptivo por remuestreo de los mismos documentos en ambos modelos."""
    difference = np.array([
        int(p["actual"] == p["predicted"]) - int(p["actual"] == p["v1"]) for p in rows
    ])
    rng = np.random.default_rng(42)
    samples = rng.choice(difference, size=(10000, len(rows))).mean(axis=1)
    return {
        "corrected": int((difference == 1).sum()), "lost": int((difference == -1).sum()),
        "gain": float(difference.mean()), "bootstrap_95": np.quantile(samples, [0.025, 0.975]).tolist(),
    }


def run(output: Path):
    if output.resolve() == PROJECT_ROOT.resolve():
        raise ValueError("Se requiere un directorio de experimento independiente.")
    splits, data, manifest = prepare(output)

    # Reconstruir la referencia anterior sin depender de pesos locales ignorados por Git.
    def legacy(name):
        mask = [r.id.startswith("v1-") for r in splits[name]]
        x, y = data[name]
        return x[mask], y[mask]

    previous, _ = train(legacy("train"), legacy("validation"), **PARAMS)
    weights, history = train(data["train"], data["validation"], **PARAMS)
    write_json(output / "history.json", history)
    raw_path = output / "checkpoint-raw.npz"
    np.savez(raw_path, **weights)
    cx, cy = data["calibration"]
    temperature = fit_temperature(logits(cx, weights), cy)
    calibrated = scale_output(weights, temperature)
    classifier, digest, size = export(output, calibrated)
    report = {
        "version": VERSION, "numpy": np.__version__, "labels": LABELS, "dataset": manifest,
        "parameters": PARAMS, "epochs_run": len(history["validation_loss"]),
        "selected_epoch": history["selected_epoch"], "temperature": temperature,
        "sha256": digest, "bytes": size, "synthetic_only": True,
        "raw_sha256": sha256(raw_path.read_bytes()).hexdigest(),
        "validation": metrics(data["validation"][1], logits(data["validation"][0], weights).argmax(axis=1)),
        "calibration": {"raw": reliability(logits(cx, weights), cy),
                        "calibrated": reliability(logits(cx, calibrated), cy)},
    }
    predictions = {}
    for name in ("test", "regression"):
        report[name], predictions[name] = evaluate(
            splits[name], data[name], data["train"],
            {"v1": previous, "raw": weights, "calibrated": calibrated}, classifier,
        )
    scores = report["test"]
    final = scores["calibrated"]
    best_base = max(scores[key]["macro_f1"] for key in ("rules", "centroids"))
    report["criteria"] = {
        "macro_f1_ge_0.85": final["macro_f1"] >= 0.85,
        "min_recall_ge_0.75": min(item["recall"] for item in final["by_class"].values()) >= 0.75,
        "gain_ge_0.02": final["macro_f1"] - best_base >= 0.02,
    }
    report["passed"] = all(report["criteria"].values())
    report["paired_accuracy_vs_v1"] = paired_accuracy(predictions["test"])
    report["errors"] = [p for p in predictions["test"] if p["actual"] != p["predicted"]]
    write_json(output / "predictions.json", predictions)
    write_json(output / "metrics.json", report)
    return report


if __name__ == "__main__":
    result = run(PROJECT_ROOT / "outputs/documental_v2")
    print(json.dumps({name: item["macro_f1"] for name, item in result["test"].items()}))
    print("Temperatura", result["temperature"], "Criterios de clasificación", result["passed"])
