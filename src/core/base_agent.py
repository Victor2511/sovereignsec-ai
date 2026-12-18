"""Firma de un agente una vez enlazados su runtime y su evidencia."""

from typing import Protocol

from src.state.security_state import SecurityState


class BaseAgent(Protocol):
    """Los nodos de dominio reciben y devuelven el estado completo del MVP."""

    def __call__(self, state: SecurityState, /) -> SecurityState: ...
