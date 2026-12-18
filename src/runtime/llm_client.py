"""Compatibilidad con la ruta anterior. La implementación vive en src.intelligence.llm."""

from src.intelligence.llm import ExternalInferenceBlocked, InferenceError, LLMClient

__all__ = ["ExternalInferenceBlocked", "InferenceError", "LLMClient"]
