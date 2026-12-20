"""Calibración multiclase por temperatura con etiquetas reservadas."""

import numpy as np

from ..architectures.document_classifier import LABELS


def _validate(logits, labels):
    z = np.asarray(logits, dtype=np.float64)
    y = np.asarray(labels)
    if (z.ndim != 2 or z.shape[1] != len(LABELS) or not len(z) or not np.isfinite(z).all()
            or y.shape != (len(z),) or y.dtype.kind not in "iu" or (y < 0).any() or (y >= z.shape[1]).any()):
        raise ValueError("Logits o etiquetas inválidos.")
    return z - z.max(axis=1, keepdims=True), y


def fit_temperature(logits, labels) -> float:
    """Busca el mínimo de NLL en la temperatura inversa por bisección."""
    z, y = _validate(logits, labels)
    truth = z[np.arange(len(y)), y]
    low, high = 0.1, 4.0
    for _ in range(60):
        beta = (low + high) / 2
        scores = np.exp(z * beta)
        derivative = ((scores * z).sum(axis=1) / scores.sum(axis=1) - truth).mean()
        if derivative == 0:
            return 1.0 if not z.any() else 1.0 / beta
        if derivative < 0:
            low = beta
        else:
            high = beta
    return 1.0 / ((low + high) / 2)


def scale_output(weights, temperature):
    """Integra T en la última capa para conservar el formato NPZ del MVP."""
    if not np.isfinite(temperature) or temperature <= 0:
        raise ValueError("Temperatura inválida.")
    return {k: (v / temperature).astype(v.dtype) if k in ("w3", "b3") else v for k, v in weights.items()}


def reliability(logits, labels):
    z, y = _validate(logits, labels)
    scores = np.exp(z)
    norm = scores.sum(axis=1)
    probs = scores / norm[:, None]
    confidence = probs.max(axis=1)
    correct = probs.argmax(axis=1) == y
    bins = []
    ece = 0.0
    indices = np.minimum((confidence * 10).astype(int), 9)
    for i in range(10):
        mask = indices == i
        if mask.any():
            acc, conf = float(correct[mask].mean()), float(confidence[mask].mean())
            ece += float(mask.mean()) * abs(acc - conf)
            bins.append(dict(bin=i, count=int(mask.sum()), accuracy=acc, confidence=conf))
    return {
        "nll": float((np.log(norm) - z[np.arange(len(y)), y]).mean()),
        "brier": float(((probs - np.eye(z.shape[1])[y]) ** 2).sum(axis=1).mean()),
        "ece": ece, "bins": bins,
    }
