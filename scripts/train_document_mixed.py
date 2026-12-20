"""Piloto v3 con ejemplos reales y evaluación externa por editor."""

import os

if __name__ == "__main__":
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = "1"

from hashlib import sha256
import json

import numpy as np

from scripts.real_documents import MANIFEST, load_real
from scripts.train_document import PARAMS, write_json
from scripts.train_document_v2 import evaluate, export, logits
from scripts.train_document_v3 import criteria, prepare
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.evaluation.calibration import fit_temperature, scale_output
from src.intelligence.deep_learning.evaluation.metrics import metrics
from src.intelligence.deep_learning.training.dataset import Example, encode
from src.intelligence.deep_learning.training.trainer import train
from src.runtime.profile_manager import PROJECT_ROOT


def augment(rows):
    # Un contexto largo y cuatro ventanas locales por documento de entrenamiento.
    result = list(rows)
    for row in rows:
        words = row.text.split()
        for i in range(0, len(words), 40):
            text = " ".join(words[i:i + 40])
            if len(text.split()) >= 20:
                result.append(Example(f"{row.id}-{i}", row.group, row.label, text))
    return result


def mixed_arrays(data, rows, held_out):
    added = augment(rows)
    x, y = encode(added)
    external = encode(held_out)
    seen = {v.tobytes() for vectors, _ in data.values() for v in vectors}
    for vector in np.vstack((x, external[0])):
        if not vector.any() or vector.tobytes() in seen:
            raise ValueError("Vector vacío o compartido entre ejemplos.")
        seen.add(vector.tobytes())
    tx, ty = data["train"]
    # Igualar la contribución sintética por clase y aumentar el peso del dominio real.
    rng = np.random.default_rng(PARAMS["seed"])
    target = np.bincount(ty).max()
    indices = list(range(len(ty)))
    for index in range(len(LABELS)):
        pool = np.flatnonzero(ty == index)
        indices.extend(rng.choice(pool, target - len(pool)))
    return {
        "mixed": (np.vstack((tx, x)), np.concatenate((ty, y))),
        "balanced": (np.vstack((tx[indices], *([x] * 4))), np.concatenate((ty[indices], *([y] * 4)))),
    }, external


def folds(rows):
    groups = [[r for r in rows if r.label == label] for label in LABELS]
    for held in zip(*groups, strict=True):
        excluded = {r.group for r in held}
        yield [r for r in rows if r.group not in excluded], held


def cross_validate(rows, data, reference):
    truth = []
    predictions = {"mixed": [], "balanced": [], "v3": []}
    for training, held in folds(rows):
        variants, (x, y) = mixed_arrays(data, training, held)
        truth.extend(y)
        predictions["v3"].extend(logits(x, reference).argmax(axis=1))
        for name, examples in variants.items():
            weights, _ = train(examples, data["validation"], **PARAMS)
            predictions[name].extend(logits(x, weights).argmax(axis=1))
    return {name: metrics(truth, pred) for name, pred in predictions.items()}


def fit(training, data):
    raw, history = train(training, data["validation"], **PARAMS)
    x, y = data["calibration"]
    temperature = fit_temperature(logits(x, raw), y)
    return raw, scale_output(raw, temperature), temperature, history


def run(output):
    if output.resolve() == PROJECT_ROOT.resolve():
        raise ValueError("Se requiere un directorio independiente.")
    splits, data = prepare(PROJECT_ROOT / "data/datasets/documental_v3",
                           PROJECT_ROOT / "data/manifests/documental_v3.json")
    real = load_real()
    output.mkdir(parents=True, exist_ok=True)
    _, reference, _, _ = fit(data["train"], data)
    path = output / "reference-v3.npz"
    np.savez(path, **reference)
    baseline = sha256(path.read_bytes()).hexdigest()
    previous = PROJECT_ROOT / "docs/evaluaciones/documental-v3.json"
    if baseline != json.loads(previous.read_bytes())["sha256"]:
        raise ValueError("Los pesos de control difieren de la fase 23.")

    cv = cross_validate(real["train"], data, reference)
    variants, external = mixed_arrays(data, real["train"], real["external"])
    selected = max(variants, key=lambda name: cv[name]["macro_f1"])
    training = variants[selected]
    raw, weights, temperature, history = fit(training, data)
    other = next(name for name in variants if name != selected)
    _, alternative, _, _ = fit(variants[other], data)
    classifier, digest, size = export(output, weights, version="mixed-v3")
    write_json(output / "history.json", history)
    report = dict(version="mixed-v3", numpy=np.__version__, labels=LABELS, parameters=PARAMS,
                  cross_validation=cv, selected=selected,
                  manifest_sha256=sha256(MANIFEST.read_text(encoding="utf8").encode()).hexdigest(),
                  reference_sha256=baseline, sha256=digest, bytes=size, temperature=temperature,
                  train_size=len(training[1]), selected_epoch=history["selected_epoch"],
                  epochs_run=len(history["validation_loss"]), activation_recommended=False)
    splits["external"], data["external"] = real["external"], external
    for name in ("external", "test", "regression"):
        scores, decisions = evaluate(splits[name], data[name], training,
                                    {"v3": reference, other: alternative, "raw": raw, "calibrated": weights},
                                    classifier, reference="v3")
        report[name] = scores
        if name == "external":
            report["decisions"] = decisions
            report["criteria"] = criteria(scores)
    write_json(output / "metrics.json", report)
    return report


if __name__ == "__main__":
    result = run(PROJECT_ROOT / "outputs/phase24/pilot")
    for split in ("external", "test", "regression"):
        print(split, {k: round(v["macro_f1"], 4) for k, v in result[split].items()})
