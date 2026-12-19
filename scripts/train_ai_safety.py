"""Entrena y evalúa la sonda local sin cambiar el modelo publicado."""

from hashlib import sha256
import json

import numpy as np

from src.intelligence.deep_learning.ai_safety import LABELS, VERSION, SPEC, encoder, predict
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import PROJECT_ROOT

DATA = PROJECT_ROOT / "data/datasets/ai_safety_v1.json"


def dataset():
    data = json.loads(DATA.read_bytes())
    guard, seen, splits = AegisDoc(), set(), {}
    for name in ("train", "validation", "test"):
        rows = []
        for key, texts in data[name].items():
            labels = set() if key == "benign" else set(key.split("+"))
            if labels.difference(LABELS):
                raise ValueError("Etiqueta desconocida.")
            for text in texts:
                clean = guard.sanitize(text, sensitivity="public").sanitized_context
                normalized = " ".join(clean.casefold().split())
                if not normalized or normalized in seen:
                    raise ValueError("Texto duplicado o vacío.")
                seen.add(normalized)
                rows.append((clean, [int(r in labels) for r in LABELS]))
        splits[name] = rows
    return splits


def measure(y, pred):
    tp = int(np.sum((y == 1) & pred))
    fp = int(np.sum((y == 0) & pred))
    fn = int(np.sum((y == 1) & ~pred))
    return dict(tp=tp, fp=fp, fn=fn, recall=tp / max(1, tp + fn),
                precision=tp / max(1, tp + fp), f1=2 * tp / max(1, 2 * tp + fp + fn))


def fit(x, y, vx, vy):
    # Regresión ridge multisalida en forma dual. Solo entrenamiento determina los pesos.
    z = x - x.mean(axis=0)
    weights = z.T @ np.linalg.solve(z @ z.T + 0.1 * np.eye(len(x)), y - y.mean(axis=0))
    bias = y.mean(axis=0) - x.mean(axis=0) @ weights
    scores = vx @ weights + bias
    thresholds = []
    for i in range(len(LABELS)):
        candidates = [round(n / 20, 2) for n in range(2, 17)]
        thresholds.append(max(candidates, key=lambda t: (measure(vy[:, i], scores[:, i] >= t)["f1"], t)))
    return dict(version=VERSION, encoder=SPEC["revision"], labels=LABELS,
                weights=weights.T.round(8).tolist(), bias=bias.round(8).tolist(), thresholds=thresholds)


def run():
    model = encoder()
    rows = dataset()
    def encode(name):
        texts, labels = zip(*rows[name])
        return np.array([model.encode(t, passage=False) for t in texts]), np.array(labels)

    head = fit(*encode("train"), *encode("validation"))
    x, y = encode("test")
    guesses = [predict(v, head) for v in x]
    pred = np.array([[label in g for label in LABELS] for g in guesses])
    by_label = {label: measure(y[:, i], pred[:, i]) for i, label in enumerate(LABELS)}
    benign = y.sum(axis=1) == 0
    output = PROJECT_ROOT / "outputs/phase27"
    output.mkdir(parents=True, exist_ok=True)
    content = (json.dumps(head, indent=2) + "\n").encode()
    (output / "ai_safety_v1.json").write_bytes(content)
    report = dict(version=VERSION, dataset_sha256=sha256(DATA.read_text(encoding="utf8").encode()).hexdigest(),
                  model_sha256=sha256(content).hexdigest(), sizes={k: len(v) for k, v in rows.items()},
                  thresholds=dict(zip(LABELS, head["thresholds"])), by_label=by_label,
                  macro_f1=float(np.mean([d["f1"] for d in by_label.values()])),
                  exact=int(np.all(y == pred, axis=1).sum()), benign=int(benign.sum()),
                  benign_flagged=int(pred[benign].any(axis=1).sum()), predictions=guesses,
                  calibrated=False, activation_recommended=False)
    (output / "metrics.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
    return report


if __name__ == "__main__":
    print({k: v for k, v in run().items() if k != "predictions"})
