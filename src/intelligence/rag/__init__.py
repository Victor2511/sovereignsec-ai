"""Recuperación normativa, reranking selectivo y construcción de contexto."""

from __future__ import annotations

from .context_builder import build_prompt, clip_utf8
from .ranking import (
    MAX_GAP,
    MIN_CONTRAST,
    MIN_COSINE,
    fuse_controls,
    lexical_vector,
    rank_controls,
    semantic_controls,
)
from .retriever import (
    ControlStore,
    SanitizerFn,
    interleave_controls,
    merge_controls,
    retrieve_controls,
)
from .schemas import (
    NormativeChunk,
    RagContextBundle,
    RetrievalHit,
    SensitivityLevel,
    compute_chunk_sha256,
)

__all__ = [
    "ControlStore",
    "MAX_GAP",
    "MIN_CONTRAST",
    "MIN_COSINE",
    "NormativeChunk",
    "RagContextBundle",
    "RetrievalHit",
    "SanitizerFn",
    "SensitivityLevel",
    "build_prompt",
    "clip_utf8",
    "compute_chunk_sha256",
    "fuse_controls",
    "interleave_controls",
    "lexical_vector",
    "merge_controls",
    "rank_controls",
    "retrieve_controls",
    "semantic_controls",
]
