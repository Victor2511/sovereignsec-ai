"""Filas de la matriz = clase real. Columnas = predicción."""

import re

import numpy as np

from ..architectures.document_classifier import LABELS

RULES = (
    r"\b(deberá\w*|obligatori\w*|prohíb\w*|prohibid\w*|norma\w*|autorización|cumplimiento|directri\w*|excepcion\w*)\b",
    r"\b(partes|proveedor\w*|pact\w*|cliente|pago|precio|factura|cláusula|acuerdo|convenio|abonará)\b",
    r"\b(primero|después|paso|abra|seleccione|pulse|verifique|revise|compruebe|guarde|registre|complete|luego)\b",
    r"\b(durante|resultados|cierre|observó|recomienda|detectó|periodo|análisis|aumentó|indicadores|trimestre)\b|%",
)


def rules(text: str) -> int:
    return int(np.argmax([len(re.findall(pattern, text.casefold())) for pattern in RULES]))


def centroid_predictions(train_data, x):
    examples, labels = train_data
    centers = np.stack([examples[labels == i].mean(axis=0) for i in range(len(LABELS))])
    centers /= np.maximum(np.linalg.norm(centers, axis=1, keepdims=True), 1e-12)
    return (x @ centers.T).argmax(axis=1)


def metrics(actual, predicted):
    matrix = np.zeros((len(LABELS), len(LABELS)), dtype=int)
    for truth, guess in zip(actual, predicted, strict=True):
        matrix[truth, guess] += 1
    if not matrix.sum():
        raise ValueError("Se requieren ejemplos para evaluar.")
    by_class = {}
    for i, label in enumerate(LABELS):
        tp = int(matrix[i, i])
        support = int(matrix[i].sum())
        positives = int(matrix[:, i].sum())
        by_class[label] = {
            "support": support, "precision": tp / max(1, positives), "recall": tp / max(1, support),
            "f1": 2 * tp / max(1, support + positives),
        }
    return {
        "accuracy": float(matrix.trace() / matrix.sum()),
        "macro_f1": sum(item["f1"] for item in by_class.values()) / len(LABELS),
        "by_class": by_class, "matrix": matrix.tolist(),
    }
