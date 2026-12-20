"""Comparación pareada sobre documental_v3 sin activar el clasificador del MVP."""

import os

if __name__ == "__main__":
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = "1"

from hashlib import sha256
import json
from pathlib import Path

import numpy as np

from scripts.train_document import PARAMS, write_json
from scripts.train_document_v2 import evaluate, export, logits
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.evaluation.calibration import fit_temperature, reliability, scale_output
from src.intelligence.deep_learning.evaluation.metrics import metrics
from src.intelligence.deep_learning.training.dataset import encode, load_v3
from src.intelligence.deep_learning.training.trainer import train
from src.runtime.profile_manager import PROJECT_ROOT

VERSION = "synthetic-v3"


def prepare(folder, manifest):
    expected = json.loads(manifest.read_bytes())
    if json.loads((folder / "manifest.json").read_bytes()) != expected:
        raise ValueError("El manifiesto no coincide con el de fase 22.")
    splits = load_v3(folder)
    arrays = {}
    seen = set()
    for name, rows in splits.items():
        arrays[name] = encode(rows)
        for vector in arrays[name][0]:
            key = vector.tobytes()
            if not vector.any() or key in seen:
                raise ValueError("Vector vacío o repetido.")
            seen.add(key)
    return splits, arrays


def paired(rows, predictions, reference):
    """Remuestreo por grupo para mantener juntas las variantes de un subtipo."""
    groups = {}
    changes = []
    for row, pred in zip(rows, predictions, strict=True):
        delta = int(pred["predicted"] == row.label) - int(pred[reference] == row.label)
        changes.append(delta)
        groups.setdefault(row.group, []).append(delta)
    totals = np.array([sum(g) for g in groups.values()])
    sizes = np.array([len(g) for g in groups.values()])
    draws = np.random.default_rng(42).integers(len(groups), size=(10000, len(groups)))
    gains = totals[draws].sum(axis=1) / sizes[draws].sum(axis=1)
    return dict(corrected=changes.count(1), lost=changes.count(-1), gain=float(np.mean(changes)),
                groups=len(groups), bootstrap_95=np.quantile(gains, [.025, .975]).tolist())


def criteria(scores):
    final = scores["calibrated"]
    baseline = max(scores[key]["macro_f1"] for key in ("rules", "centroids"))
    return {
        "macro_f1_ge_0.85": final["macro_f1"] >= .85,
        "min_recall_ge_0.75": min(item["recall"] for item in final["by_class"].values()) >= .75,
        "gain_ge_0.02": final["macro_f1"] - baseline >= .02,
    }


def run(output: Path):
    if output.resolve() == PROJECT_ROOT.resolve():
        raise ValueError("Directorio de experimento independiente obligatorio.")
    folder = PROJECT_ROOT / "data/datasets/documental_v3"
    manifest = PROJECT_ROOT / "data/manifests/documental_v3.json"
    splits, data = prepare(folder, manifest)
    output.mkdir(parents=True, exist_ok=True)

    def subset(split, prefixes):
        mask = [row.id.startswith(prefixes) for row in splits[split]]
        x, y = data[split]
        return x[mask], y[mask]

    # Los pesos históricos se reconstruyen con las filas y el orden originales.
    models, prior = {}, {}
    for version, prefixes in (("v1", ("v1-",)), ("v2", ("v1-", "v2-"))):
        weights, _ = train(subset("train", prefixes), subset("validation", prefixes), **PARAMS)
        if version == "v2":
            cx, cy = subset("calibration", prefixes)
            weights = scale_output(weights, fit_temperature(logits(cx, weights), cy))
        models[version] = weights
        path = output / f"reference-{version}.npz"
        np.savez(path, **weights)
        digest = sha256(path.read_bytes()).hexdigest()
        previous = json.loads((PROJECT_ROOT / f"docs/evaluaciones/documental-{version}.json").read_bytes())
        prior[version] = dict(sha256=digest, matches_previous=digest == previous["sha256"])

    raw, history = train(data["train"], data["validation"], **PARAMS)
    write_json(output / "history.json", history)
    checkpoint = output / "checkpoint-raw.npz"
    np.savez(checkpoint, **raw)
    cx, cy = data["calibration"]
    temperature = fit_temperature(logits(cx, raw), cy)
    calibrated = scale_output(raw, temperature)
    models.update(raw=raw, calibrated=calibrated)
    classifier, digest, size = export(output, calibrated, version=VERSION)
    vx, vy = data["validation"]
    report = dict(
        version=VERSION, labels=LABELS, synthetic_only=True, numpy=np.__version__, parameters=PARAMS,
        dataset={k: v for k, v in json.loads(manifest.read_bytes())["files"].items() if k in splits},
        references=prior, activation_recommended=False,
        epochs_run=len(history["validation_loss"]), selected_epoch=history["selected_epoch"],
        temperature=temperature, sha256=digest, bytes=size, raw_sha256=sha256(checkpoint.read_bytes()).hexdigest(),
        validation=metrics(vy, logits(vx, raw).argmax(axis=1)),
        calibration={n: reliability(logits(cx, models[n]), cy) for n in ("raw", "calibrated")},
        paired={}, by_source={},
    )
    predictions = {}
    for split in ("test", "regression"):
        rows = splits[split]
        scores, preds = evaluate(rows, data[split], data["train"], models, classifier)
        report[split] = scores
        predictions[split] = preds
        v2 = logits(data[split][0], models["v2"]).argmax(axis=1)
        for pred, index in zip(preds, v2, strict=True):
            pred["v2"] = LABELS[index]
        report["paired"][split] = {v: paired(rows, preds, v) for v in ("v1", "v2")}
        sources = ("manual", "gretel") if split == "test" else ("v1", "v2")
        for source in sources:
            part = [p for p in preds if p["id"].startswith(source + "-")]
            report["by_source"][source] = {
                "size": len(part),
                **{k: sum(p[k] == p["actual"] for p in part) for k in ("v1", "v2", "predicted")},
            }
    report["criteria"] = criteria(report["test"])
    report["passed"] = all(report["criteria"].values())
    report["errors"] = [p for p in predictions["test"] if p["predicted"] != p["actual"]]
    write_json(output / "predictions.json", predictions)
    write_json(output / "metrics.json", report)
    return report


if __name__ == "__main__":
    result = run(PROJECT_ROOT / "outputs/documental_v3")
    print(json.dumps({name: score["macro_f1"] for name, score in result["test"].items()}))
    print("Temperatura", result["temperature"], "Criterios de clasificación", result["passed"])
