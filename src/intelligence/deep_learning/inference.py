"""Frontera local de inferencia. Solo acepta texto aportado de forma explícita."""

from dataclasses import dataclass
from pathlib import Path

from src.intelligence.embeddings import embed
from src.observability.tracing import observe
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import PROJECT_ROOT, RuntimeProfile

from .model_registry import load_document_model

MAX_DOCUMENT_BYTES = 64 * 1024


@dataclass(frozen=True)
class Prediction:
    status: str
    version: str | None = None
    label: str | None = None
    score: float | None = None


class DocumentClassifier:
    def __init__(self, profile: RuntimeProfile, *, root: Path = PROJECT_ROOT):
        self._loaded = load_document_model(profile, root)
        self._profile = profile.name

    @property
    def status(self) -> str:
        return self._loaded.status

    @property
    def version(self) -> str | None:
        return self._loaded.version

    def classify(self, text: str) -> Prediction:
        with observe("classifier", self._profile, version=self.version) as outcome:
            result = self._classify(text)
            outcome.status = result.status
            return result

    def _classify(self, text: str) -> Prediction:
        loaded = self._loaded
        if loaded.model is None:
            return Prediction(loaded.status, loaded.version)
        if not text.strip() or len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            return Prediction("invalid_input", loaded.version)
        clean = AegisDoc().sanitize(text, sensitivity="internal").sanitized_context
        vector = embed(clean)
        if not any(vector):
            return Prediction("invalid_input", loaded.version)
        try:
            label, score = loaded.model.predict(vector)
        except (FloatingPointError, ValueError):
            return Prediction("inference_error", loaded.version)
        return Prediction("ok", loaded.version, label, score)
