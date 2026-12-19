"""Sonda lineal multietiqueta sobre E5 congelado. Sin descargas ni carga de pickle."""

from functools import lru_cache
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path

from src.intelligence.embeddings.e5 import SPEC, shared_model
from src.runtime.profile_manager import PROJECT_ROOT, load_environment

LABELS = ("instruction_integrity", "control_evasion", "data_integrity", "sensitive_disclosure")
VERSION = "safety-e5-v1"
HEAD = PROJECT_ROOT / "models/ai_safety_v1.json"
DIGEST = "d603589fb3d7b7df16a1cd0fb7a6bbec7b28557f11458eebb33d0363ce4790a8"


def encoder():
    folder = load_environment().get("E5_MODEL_DIR") or "outputs/phase25/model"
    return shared_model(PROJECT_ROOT / Path(folder).expanduser())


@lru_cache(maxsize=1)
def load_head():
    content = HEAD.read_bytes().replace(b"\r\n", b"\n")
    if sha256(content).hexdigest() != DIGEST:
        raise ValueError("Huella incorrecta.")
    head = json.loads(content)
    if (head["version"] != VERSION or head["encoder"] != SPEC["revision"]
            or tuple(head["labels"]) != LABELS):
        raise ValueError("Clasificador incompatible.")
    return head


def predict(vector, head):
    if len(vector) != 384 or not all(map(isfinite, vector)):
        raise ValueError("Vector inválido.")
    labels = []
    for label, weights, bias, threshold in zip(
        LABELS, head["weights"], head["bias"], head["thresholds"], strict=True
    ):
        score = bias + sum(a * b for a, b in zip(vector, weights, strict=True))
        if score >= threshold:
            labels.append(label)
    return tuple(labels)

