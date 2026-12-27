from __future__ import annotations

import math
import re
import time
from pathlib import Path
from typing import Any, Sequence

from .loader import LoadedOnnxModel, load_onnx_session
from .schemas import RankedChunk

_TOKEN_RE = re.compile(r"[a-z0-9_./:-]{2,}", re.I)


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _tokenize_terms(text: str) -> set[str]:
    return {tok.lower() for tok in _TOKEN_RE.findall(text)}


def _extract_pair_feeds(session: Any, query: str, passage: str) -> dict[str, Any]:
    feeds: dict[str, Any] = {}
    inputs = session.get_inputs()
    combined = f"{query} [SEP] {passage}"

    for idx, inp in enumerate(inputs):
        shape = inp.shape or []
        dtype = (inp.type or "").lower()
        if "int64" in dtype:
            length = shape[1] if len(shape) > 1 and isinstance(shape[1], int) and shape[1] > 0 else 32
            src = query if idx == 0 else passage if len(inputs) > 1 else combined
            tokens = [min(ord(ch), 32000) for ch in src[:length]]
            tokens.extend([0] * max(0, length - len(tokens)))
            feeds[inp.name] = [tokens]
        else:
            feeds[inp.name] = [[combined]]
    return feeds


class RagReranker:
    """Reordenador ligero de fragmentos RAG con soporte ONNX (CUDA/CPU) y respaldo léxico."""

    def __init__(
        self,
        *,
        model_path: str | Path | None = None,
        manifest_path: str | Path | None = None,
        profile: str = "full",
        verify_sha256: bool = True,
    ) -> None:
        self.profile = profile
        self.loaded: LoadedOnnxModel | None = None

        if model_path is not None and Path(model_path).is_file():
            self.loaded = load_onnx_session(
                name="reranker",
                model_path=model_path,
                profile=profile,
                manifest_path=manifest_path,
                verify_sha256=verify_sha256,
            )

    def _lexical_score(self, query_terms: set[str], text: str) -> float:
        if not query_terms:
            return 0.0
        chunk_terms = _tokenize_terms(text)
        if not chunk_terms:
            return 0.0
        overlap = len(query_terms & chunk_terms)
        return round(overlap / math.sqrt(len(query_terms) * len(chunk_terms)), 6)

    def rerank(
        self,
        query: str,
        chunks: Sequence[dict[str, Any] | RankedChunk],
        *,
        top_k: int = 5,
        max_context_bytes: int | None = None,
    ) -> tuple[list[RankedChunk], float]:
        t0 = time.perf_counter()
        if not chunks or top_k <= 0:
            return [], 0.0

        query_terms = _tokenize_terms(query)
        scored: list[RankedChunk] = []

        for idx, item in enumerate(chunks):
            if isinstance(item, RankedChunk):
                chunk_id = item.chunk_id
                text = item.text
                source = item.source
                base_score = item.score
            else:
                chunk_id = str(item.get("chunk_id", f"chunk_{idx}"))
                text = str(item.get("text", ""))
                source = item.get("source")
                base_score = float(item.get("score", 0.0))

            if self.loaded is not None:
                feeds = _extract_pair_feeds(self.loaded.session, query, text)
                outputs = self.loaded.session.run(None, feeds)
                raw = outputs[0]
                val = float(raw[0][0]) if hasattr(raw[0], "__len__") else float(raw[0])
                score = val if 0.0 <= val <= 1.0 else _sigmoid(val)
            else:
                lex = self._lexical_score(query_terms, text)
                score = round(0.75 * lex + 0.25 * max(0.0, min(1.0, base_score)), 6)

            scored.append(
                RankedChunk(
                    chunk_id=chunk_id,
                    score=round(float(score), 6),
                    text=text,
                    source=source,
                )
            )

        scored.sort(key=lambda c: c.score, reverse=True)
        selected = scored[:top_k]

        if max_context_bytes is not None and max_context_bytes > 0:
            budgeted: list[RankedChunk] = []
            used = 0
            for chunk in selected:
                size = len(chunk.text.encode("utf-8"))
                if budgeted and used + size > max_context_bytes:
                    break
                budgeted.append(chunk)
                used += size
            selected = budgeted

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return selected, latency_ms
