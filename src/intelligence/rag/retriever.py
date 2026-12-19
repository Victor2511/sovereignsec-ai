"""Selección, saneamiento y orden estable de controles en los dos perfiles."""

from itertools import zip_longest
from typing import Protocol

from src.privacy.aegisdoc import AegisDoc, Sensitivity


class ControlStore(Protocol):
    def query_controls(self, text: str, /) -> list[str]: ...


def retrieve_controls(
    store: ControlStore, query: str, *, aegisdoc: AegisDoc, top_k: int, sensitivity: Sensitivity = "internal",
) -> list[str]:
    """Obtiene las referencias locales para una consulta del agente."""
    # Mantener los almacenes del MVP que solo implementan query_controls.
    if hasattr(type(store), "query_context_controls"):
        results = store.query_context_controls(query)
    else:
        results = store.query_controls(query)
    return [
        aegisdoc.sanitize(control, sensitivity=sensitivity).sanitized_context
        for control in results[:top_k]
    ]


def merge_controls(
    previous: list[str], current: list[str], *, summarize_all: bool, top_k: int,
) -> list[str]:
    """Mantiene el primer control previo o toda la prioridad previa al consolidar."""
    ordered = [*previous, *current] if summarize_all else [*previous[:1], *current, *previous[1:]]
    return list(dict.fromkeys(ordered))[:top_k]


def interleave_controls(groups: list[list[str]], *, top_k: int) -> list[str]:
    """Combina ramas paralelas por posición, sin que una rama monopolice el contexto."""
    ordered = (item for row in zip_longest(*groups) for item in row if item is not None)
    return list(dict.fromkeys(ordered))[:top_k]
