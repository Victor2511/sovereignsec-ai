"""Clasificación de la redacción de recomendaciones con E5 local congelado."""

from functools import lru_cache
from hashlib import sha256
import json
from math import isfinite

from src.intelligence.embeddings.e5 import SPEC
from src.runtime.profile_manager import PROJECT_ROOT

HEAD = PROJECT_ROOT / "models/red_quality_v1.json"
DIGEST = "9d4523782f457f8f8f72bdafa219483c9dc8798fd5a98fd674db4515401e9f8d"
VERSION = "red-quality-e5-v1"


@lru_cache(maxsize=1)
def load_head():
    raw = HEAD.read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Huella incorrecta.")
    head = json.loads(raw)
    if head["version"] != VERSION or head["encoder"] != SPEC["revision"]:
        raise ValueError("Clasificador incompatible.")
    return head


def classify(vector, head):
    if len(vector) != 384 or not all(map(isfinite, vector)):
        raise ValueError("Vector inválido.")
    score = head["bias"] + sum(a * b for a, b in zip(vector, head["weights"], strict=True))
    if abs(score) <= head["margin"]:
        return "uncertain"
    return "vague" if score > 0 else "specific"
