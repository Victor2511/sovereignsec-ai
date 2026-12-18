"""Recuperación y preparación del contexto, sin dependencias del backend vectorial."""

from .context_builder import build_prompt, clip_utf8
from .retriever import interleave_controls, merge_controls, retrieve_controls

__all__ = ["build_prompt", "clip_utf8", "interleave_controls", "merge_controls", "retrieve_controls"]
