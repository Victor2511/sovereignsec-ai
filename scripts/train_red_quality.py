"""Entrena la capa de redacción con ejemplos sintéticos y prueba reservada."""

from hashlib import sha256
import json

import numpy as np

from src.intelligence.deep_learning.red_quality import VERSION, classify
from src.intelligence.embeddings.e5 import SPEC, local_encoder
from src.runtime.profile_manager import PROJECT_ROOT

DATA = PROJECT_ROOT / "data/datasets/red_quality.json"


def train():
    data = json.loads(DATA.read_bytes())
    encoder = local_encoder()
    rows = [(text, label) for label, items in data["train"].items() for text in items]
    x = np.array([encoder.encode(text, passage=False) for text, _ in rows])
    y = np.array([1 if label == "vague" else -1 for _, label in rows])
    center = x.mean(axis=0)
    x -= center
    weights = x.T @ np.linalg.solve(x @ x.T + .1 * np.eye(len(x)), y)
    head = dict(version=VERSION, encoder=SPEC["revision"], weights=weights.tolist(),
                bias=float(-center @ weights), margin=.15)
    raw = (json.dumps(head, indent=2) + "\n").encode()
    predictions = {}
    for label, items in data["test"].items():
        predictions[label] = [classify(encoder.encode(text, passage=False), head) for text in items]
    report = dict(synthetic_only=True, train=len(rows), sha256=sha256(raw).hexdigest(),
                  predictions=predictions)
    folder = PROJECT_ROOT / "outputs/phase31"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "red_quality_v1.json").write_bytes(raw)
    (folder / "metrics.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
    print(report)


if __name__ == "__main__":
    train()
