"""Adaptador de agentes al canal de salida de cada rama paralela."""

from src.core import BaseAgent
from src.state.security_state import SecurityState


def parallel_node(name: str, run_agent: BaseAgent):
    def run(state: SecurityState) -> dict[str, SecurityState]:
        return {f"{name}_result": run_agent(state)}

    return run
