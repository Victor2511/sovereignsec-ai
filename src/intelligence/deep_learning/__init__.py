"""Clasificación documental opcional. Importar el paquete no carga pesos ni NumPy."""

from .inference import DocumentClassifier, Prediction

__all__ = ["DocumentClassifier", "Prediction"]
