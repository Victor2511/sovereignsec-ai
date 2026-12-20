"""MLP documental v1. Este módulo se importa solo al habilitar la inferencia."""

from io import BytesIO
from zipfile import ZipFile

import numpy as np

from src.intelligence.embeddings import VECTOR_SIZE

LABELS = ("politica", "contrato", "procedimiento", "informe")
SHAPES = {
    "w1": (VECTOR_SIZE, 64), "b1": (64,),
    "w2": (64, 32), "b2": (32,),
    "w3": (32, len(LABELS)), "b3": (len(LABELS),),
}


class DocumentMLP:
    def __init__(self, data: bytes):
        # Limitar también el tamaño descomprimido antes de abrir las matrices.
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != len(SHAPES) or set(archive.namelist()) != {f"{k}.npy" for k in SHAPES}:
                raise ValueError("Inventario de tensores incompatible.")
            if sum(entry.file_size for entry in entries) > 512 * 1024:
                raise ValueError("Pesos demasiado grandes.")

        with np.load(BytesIO(data), allow_pickle=False) as archive:
            self.weights = {}
            for name, shape in SHAPES.items():
                tensor = archive[name]
                if not isinstance(tensor, np.ndarray) or tensor.shape != shape or tensor.dtype != np.float32:
                    raise ValueError("Tensor incompatible.")
                if not np.isfinite(tensor).all():
                    raise ValueError("Tensor incompatible.")
                self.weights[name] = tensor

    def predict(self, vector: list[float]) -> tuple[str, float]:
        weights = self.weights
        x = np.asarray(vector, dtype=np.float32)
        with np.errstate(over="raise", invalid="raise", under="ignore"):
            hidden = np.maximum(0, x @ weights["w1"] + weights["b1"])
            hidden = np.maximum(0, hidden @ weights["w2"] + weights["b2"])
            logits = hidden @ weights["w3"] + weights["b3"]
            scores = np.exp(logits - logits.max())
            scores /= scores.sum()
        if not np.isfinite(scores).all():
            raise ValueError("Resultado no finito.")
        index = int(scores.argmax())
        return LABELS[index], float(scores[index])
