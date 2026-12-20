"""Entrenamiento reproducible sobre ventanas sintéticas, sin abrir casos ni sesiones."""

import json
from hashlib import sha256

import numpy as np

from src.intelligence.deep_learning.blue_anomaly import FEATURES, VERSION, WINDOW, score
from src.runtime.profile_manager import PROJECT_ROOT
from src.tools.blue_windows import aggregate


def generate(seed, count, kind="normal"):
    rng = np.random.default_rng(seed)
    windows = []
    for _ in range(count):
        events = []
        typical = rng.uniform(7, 10)
        rate = rng.uniform(.01, .08)
        destinations = int(rng.integers(3, 10))
        for i in range(WINDOW):
            failed = rng.random() < rate
            size = int(rng.lognormal(typical, .85)) if rng.random() < .9 else None
            port = int(rng.choice([80, 443, 53, 123], p=[.25, .6, .1, .05]))
            target = int(rng.integers(destinations))
            if kind == "failures":
                failed = rng.random() < .4
            elif kind == "volume" and i == 0:
                size = int(rng.lognormal(16, 1.5))
            elif kind == "diversity":
                target = int(rng.integers(35))
            elif kind == "shift":
                size = int(rng.lognormal(11, .85))
            elif kind != "normal" and kind != "volume":
                raise ValueError("Escenario desconocido.")
            events.append((failed, size, port, target))
        windows.append(aggregate(events))
    return np.asarray(windows)


def fit(train, epochs=250):
    mean = train.mean(axis=0)
    scale = np.maximum(train.std(axis=0), .02)
    x = (train - mean) / scale
    rng = np.random.default_rng(42)
    dims = (6, 8, 2, 8, 6)
    params = []
    for a, b in zip(dims, dims[1:]):
        params.extend([rng.normal(0, (2 / (a + b)) ** .5, (a, b)), np.zeros(b)])
    first = [np.zeros_like(p) for p in params]
    second = [np.zeros_like(p) for p in params]
    for step in range(1, epochs + 1):
        layers = [x]
        for j in range(0, 8, 2):
            z = layers[-1] @ params[j] + params[j + 1]
            layers.append(np.tanh(z) if j < 6 else z)
        delta = 2 * (layers[-1] - x) / x.size
        grads = []
        for j in reversed(range(4)):
            grads[:0] = [layers[j].T @ delta, delta.sum(axis=0)]
            if j:
                delta = (delta @ params[2 * j].T) * (1 - layers[j] ** 2)
        for j, grad in enumerate(grads):
            first[j] = .9 * first[j] + .1 * grad
            second[j] = .999 * second[j] + .001 * grad ** 2
            params[j] -= .01 * first[j] / (1 - .9 ** step) / (
                np.sqrt(second[j] / (1 - .999 ** step)) + 1e-8)
    return dict(version=VERSION, features=FEATURES, window=WINDOW, mean=mean.tolist(), scale=scale.tolist(),
                layers=[dict(columns=w.T.tolist(), bias=b.tolist()) for w, b in zip(params[::2], params[1::2])])


def run():
    model = fit(generate(100, 600))
    calibration = [score(row, model) for row in generate(101, 200)]
    model["threshold"] = float(np.quantile(calibration, .98))
    content = (json.dumps(model, indent=2) + "\n").encode()
    report = dict(train=600, calibration=200, threshold=model["threshold"], sha256=sha256(content).hexdigest(),
                  scenarios={}, synthetic_only=True, activation_recommended=False)
    for i, kind in enumerate(("normal", "failures", "volume", "diversity", "shift")):
        rows = generate(102 + i, 50 if i else 200, kind)
        flagged = [j for j, row in enumerate(rows, 1) if score(row, model) > model["threshold"]]
        report["scenarios"][kind] = dict(total=len(rows), flagged=len(flagged), positions=flagged)
    fp = report["scenarios"]["normal"]["flagged"]
    tp = sum(v["flagged"] for k, v in report["scenarios"].items() if k != "normal")
    report.update(precision=tp / max(1, tp + fp), recall=tp / 200, false_positive_rate=fp / 200,
                  f1=2 * tp / (200 + tp + fp))
    folder = PROJECT_ROOT / "outputs/phase29"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "blue_ae_v1.json").write_bytes(content)
    (folder / "metrics.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
    return report


if __name__ == "__main__":
    result = run()
    print({k: v["flagged"] for k, v in result.pop("scenarios").items()})
    print(result)
