"""Selección, saneamiento y orden estable de controles en los dos perfiles."""

from __future__ import annotations

from collections.abc import Callable
from itertools import zip_longest
from typing import Protocol


class ControlStore(Protocol):
    def query_controls(self, text: str, /) -> list[str]: ...


SanitizerFn = Callable[[str], str]


def _default_sanitize(text: str) -> str:
    return text


def retrieve_controls(
    store: ControlStore,
    query: str,
    *,
    top_k: int,
    sanitize: SanitizerFn = _default_sanitize,
) -> list[str]:
    """Obtiene las referencias locales para una consulta del agente."""
    if hasattr(type(store), "query_context_controls"):
        results = store.query_context_controls(query)  # type: ignore[attr-defined]
    else:
        results = store.query_controls(query)
    return [sanitize(control) for control in results[:top_k]]


def merge_controls(
    previous: list[str],
    current: list[str],
    *,
    summarize_all: bool,
    top_k: int,
) -> list[str]:
    """Mantiene el primer control previo o toda la prioridad previa al consolidar."""
    ordered = [*previous, *current] if summarize_all else [*previous[:1], *current, *previous[1:]]
    return list(dict.fromkeys(ordered))[:top_k]


def interleave_controls(groups: list[list[str]], *, top_k: int) -> list[str]:
    """Combina ramas paralelas por posición, sin que una rama monopolice el contexto."""
    ordered = (item for row in zip_longest(*groups) for item in row if item is not None)
    return list(dict.fromkeys(ordered))[:top_k]
