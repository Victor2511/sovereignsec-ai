"""Autoencoder local de agregados de red. La inferencia solo usa la biblioteca estándar."""

from functools import lru_cache
from hashlib import sha256
import json
from math import isfinite, tanh
from pathlib import Path

VERSION = "blue-ae-v1"
WINDOW = 20
FEATURES = ("failure_share", "volume_share", "mean_log_bytes", "peak_log_bytes",
            "port_diversity", "destination_diversity")
MODEL = Path(__file__).resolve().parents[3] / "models/blue_ae_v1.json"
DIGEST = "73ee006ebd0a272022390ad75ddbc816b6efc9216f48528ebed355c9fcf8eafc"


@lru_cache(maxsize=1)
def weights():
    data = MODEL.read_bytes().replace(b"\r\n", b"\n")
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("Huella incorrecta del autoencoder.")
    obj = json.loads(data)
    if obj["version"] != VERSION or tuple(obj["features"]) != FEATURES or obj["window"] != WINDOW:
        raise ValueError("Modelo incompatible.")
    return obj


def score(values, model):
    x = [(v - m) / s for v, m, s in zip(values, model["mean"], model["scale"], strict=True)]
    h = x
    for i, layer in enumerate(model["layers"]):
        z = [bias + sum(a * b for a, b in zip(h, column, strict=True))
             for bias, column in zip(layer["bias"], layer["columns"], strict=True)]
        h = [tanh(v) for v in z] if i < 3 else z
    error = sum((a - b) ** 2 for a, b in zip(x, h, strict=True)) / len(x)
    if not isfinite(error):
        raise ValueError("Error de reconstrucción no finito.")
    return error
