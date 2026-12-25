from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field

SensitivityLevel = Literal["public", "internal", "confidential", "restricted"]


def compute_chunk_sha256(framework: str, control_id: str, text: str) -> str:
    """Calcula un hash SHA-256 canónico para trazabilidad normativa."""
    canonical = f"{framework.strip()}|{control_id.strip()}|{text.strip()}".encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class NormativeChunk(BaseModel):
    """Unidad mínima de norma o control (ISO 27001, 42001, NIST CSF, OWASP LLM)."""

    control_id: str
    framework: str
    title: str = ""
    text: str
    sha256: str | None = None
    sensitivity: SensitivityLevel = "internal"
    metadata: dict[str, Any] = Field(default_factory=dict)
    embedding: list[float] | None = None

    def resolved_sha256(self) -> str:
        digest = (self.sha256 or "").strip()
        if digest:
            return digest
        return compute_chunk_sha256(self.framework, self.control_id, self.text)

    def to_document_text(self) -> str:
        header = f"{self.framework} {self.control_id}"
        if self.title.strip():
            header = f"{header} | {self.title.strip()}"
        return f"{header}\n{self.text.strip()}".strip()


class RetrievalHit(BaseModel):
    """Resultado reordenado y saneado listo para composición o evidencia."""

    id: str
    control_id: str
    framework: str
    title: str = ""
    snippet: str
    sha256: str
    sensitivity: SensitivityLevel = "internal"
    score: float = Field(ge=0.0, le=1.0)
    cosine_f32: float | None = None
    embedding: list[float] | None = None

    def to_retriever_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "control_id": self.control_id,
            "framework": self.framework,
            "title": self.title,
            "snippet": self.snippet,
            "sha256": self.sha256,
            "sensitivity": self.sensitivity,
            "score": self.score,
        }
        if self.cosine_f32 is not None:
            payload["cosine_f32"] = self.cosine_f32
        if self.embedding is not None:
            payload["embedding"] = self.embedding
        return payload


class RagContextBundle(BaseModel):
    """Paquete estructurado para conectar retriever.py, ranking.py y context_builder.py."""

    query: str
    sanitized_scope: str = ""
    hits: list[RetrievalHit] = Field(default_factory=list)
    controls: list[str] = Field(default_factory=list)
    input_budget_bytes: int = Field(default=4096, gt=0)
    abstained: bool = False
    abstention_reason: str | None = None
