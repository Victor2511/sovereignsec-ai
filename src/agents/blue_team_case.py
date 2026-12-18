"""API estable del caso Blue Team para CLI, Streamlit y consumidores Python."""

from src.agents.blue_team_agent import build_detection_artifacts
from src.runtime.llm_client import LLMClient
from src.services.blue_team.evidence import add_case_evidence
from src.services.blue_team.memory import memory_plugins_for_question
from src.services.blue_team.models import CaseAnswer, CaseMode
from src.services.blue_team.questions import resolve_question
from src.services.blue_team.ranking import rank_references
from src.services.blue_team.reporting import compose_report
from src.tools.dfir_evidence import CaseEvidence
from src.tools.dfir_native import tool_inventory

__all__ = [
    "CaseAnswer", "CaseMode", "add_case_evidence", "answer_case",
    "memory_plugins_for_question", "render_case_report",
]


def answer_case(
    case: tuple[CaseEvidence, ...], question: str, *, mode: CaseMode = "auto", focus_pid: str | None = None,
    llm: LLMClient | None = None,
) -> CaseAnswer:
    answer = resolve_question(
        case, question, mode=mode, focus_pid=focus_pid,
        render_case_report=render_case_report, tool_inventory=tool_inventory,
    )
    return rank_references(answer, question, has_evidence=bool(case), llm=llm)


def render_case_report(case: tuple[CaseEvidence, ...]) -> str:
    return compose_report(case, build_detection_artifacts=build_detection_artifacts)
