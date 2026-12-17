"""Grafo de análisis pasivo y consolidación de informes para ambos perfiles."""

from collections.abc import Callable
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import PureWindowsPath
from typing import Literal, NotRequired, cast
from uuid import uuid4

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langsmith import tracing_context

from src.agents._common import AgentRuntime
from src.agents.aegis_agent import run_aegis_agent
from src.agents.ai_safety_agent import run_ai_safety
from src.agents.blue_team_agent import run_blue_team
from src.agents.cloud_sec_agent import run_cloud_sec
from src.agents.grc_agent import run_grc
from src.agents.red_team_agent import run_red_team
from src.agents.report_agent import run_report
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import RuntimeProfile, load_profile
from src.state.security_state import ProfileType, SecurityState
from src.tools.pcap_ingestor import CAPTURE_SUFFIXES

EvidenceKind = Literal["notes", "http", "logs", "iac"]
EVIDENCE_LABELS: dict[EvidenceKind, str] = {
    "notes": "Contexto de auditoría",
    "http": "Instantánea HTTP",
    "logs": "Registros SOC",
    "iac": "Infraestructura como código",
}
_BASELINE_QUERIES: dict[EvidenceKind, str] = {
    "notes": "ISO IEC 42001 evaluación de impacto política inteligencia artificial riesgos",
    "http": "OWASP Top 10 controles de acceso configuraciones inseguras",
    "logs": "NIST CSF monitoreo de redes autenticación incidentes",
    "iac": "ISO 27001 control de acceso secretos y configuración segura",
}


@dataclass(frozen=True)
class Evidence:
    text: str
    kind: EvidenceKind = "notes"
    filename: str = "manifest.yaml"


class _ParallelState(SecurityState):
    red_team_result: NotRequired[SecurityState]
    blue_team_result: NotRequired[SecurityState]
    cloud_sec_result: NotRequired[SecurityState]
    ai_safety_result: NotRequired[SecurityState]


def create_runtime(profile: RuntimeProfile) -> AgentRuntime:
    aegisdoc = AegisDoc()
    try:
        llm = LLMClient(profile, aegisdoc=aegisdoc)
    except ValueError:
        llm = None
    return AgentRuntime(profile=profile, store=ChromaStore(profile=profile), llm=llm, aegisdoc=aegisdoc)


def _initial_state(target_scope: str, profile: ProfileType) -> SecurityState:
    return {
        "session_id": uuid4().hex,
        "profile": profile,
        "target_scope": target_scope,
        "raw_input_summary": "",
        "sanitized_context": "",
        "contains_sensitive_data": False,
        "redaction_log": [],
        "retrieved_controls": [],
        "findings": [],
        "artifacts": {},
        "errors": [],
    }


def _parallel_node(name: str, run_agent: Callable[[SecurityState], SecurityState]):
    def run(state: SecurityState) -> dict[str, SecurityState]:
        return {f"{name}_result": run_agent(state)}

    return run


def _join_nodes(names: list[str], top_k: int):
    def merge(state: _ParallelState) -> dict:
        original_artifacts = state["artifacts"]
        findings = {finding["id"]: finding for finding in state["findings"]}
        artifacts = dict(original_artifacts)
        errors = list(state["errors"])
        redactions = list(state["redaction_log"])
        controls = [state["retrieved_controls"]]
        sensitive = state["contains_sensitive_data"]
        results = cast(dict[str, SecurityState], state)
        for name in names:
            result = results[f"{name}_result"]
            findings.update((finding["id"], finding) for finding in result["findings"])
            artifacts.update(
                (key, value) for key, value in result["artifacts"].items() if original_artifacts.get(key) != value
            )
            errors.extend(result["errors"])
            redactions.extend(result["redaction_log"])
            controls.append(result["retrieved_controls"])
            sensitive |= result["contains_sensitive_data"]
        interleaved = [item for group in zip_longest(*controls) for item in group if item is not None]
        return {
            "findings": list(findings.values()),
            "artifacts": artifacts,
            "errors": list(dict.fromkeys(errors)),
            "redaction_log": list(dict.fromkeys(redactions)),
            "contains_sensitive_data": sensitive,
            "retrieved_controls": list(dict.fromkeys(interleaved))[:top_k],
        }

    return merge


def build_workflow(runtime: AgentRuntime, evidence: Evidence) -> CompiledStateGraph:
    """Registra nodos especializados y compila el flujo para el perfil del runtime."""
    graph = StateGraph(SecurityState)

    def prepare(state: SecurityState) -> dict:
        if state["profile"] != runtime.profile.name:
            raise ValueError("El perfil del estado debe coincidir con el perfil del flujo.")
        scope = runtime.aegisdoc.sanitize(state["target_scope"], sensitivity="public")
        capture = evidence.kind == "logs" and PureWindowsPath(evidence.filename).suffix.lower() in CAPTURE_SUFFIXES
        context = runtime.aegisdoc.sanitize(evidence.text, sensitivity="forensic" if capture else "public")
        runtime.store.seed_baseline_controls()
        controls = runtime.store.query_controls(_BASELINE_QUERIES[evidence.kind])[:runtime.profile.rag_top_k]
        return {
            **context.as_state_update(),
            "target_scope": scope.sanitized_context,
            "raw_input_summary": EVIDENCE_LABELS[evidence.kind],
            "contains_sensitive_data": context.contains_sensitive_data or scope.contains_sensitive_data,
            "redaction_log": [
                *state["redaction_log"],
                *(f"Alcance · {entry}" for entry in scope.redaction_log),
                *(f"Evidencia · {entry}" for entry in context.redaction_log),
                *(["Evidencia · resumen forense saneado durante la ingesta"] if capture else []),
            ],
            "retrieved_controls": [runtime.aegisdoc.sanitize(control).sanitized_context for control in controls],
        }

    domain_agents: dict[str, Callable[[SecurityState], SecurityState]] = {
        "red_team": lambda state: run_red_team(
            state, runtime, snapshot=state["sanitized_context"] if evidence.kind == "http" else "",
        ),
        "blue_team": lambda state: run_blue_team(state, runtime, logs=evidence.text if evidence.kind == "logs" else ""),
        "cloud_sec": lambda state: run_cloud_sec(
            state, runtime, filename=evidence.filename if evidence.kind == "iac" else "manifest.yaml",
            source=evidence.text if evidence.kind == "iac" else "",
        ),
        "ai_safety": lambda state: run_ai_safety(state, runtime),
    }

    graph.add_node("prepare", prepare)
    graph.add_node("aegis", lambda state: run_aegis_agent(state, runtime, raw_text=evidence.text))
    graph.add_node("grc", lambda state: run_grc(state, runtime, generate_report=False))
    graph.add_node("report", lambda state: run_report(state, runtime))
    graph.add_edge(START, "prepare")
    graph.add_edge("prepare", "aegis")
    previous = "aegis"

    if runtime.profile.execution_mode == "strict_sequential":
        for name, run_agent in domain_agents.items():
            graph.add_node(name, run_agent)
            graph.add_edge(previous, name)
            previous = name
    else:
        names = list(domain_agents)
        capacity = runtime.profile.max_concurrent_agents
        for start in range(0, len(names), capacity):
            batch = names[start:start + capacity]
            barrier = f"merge_{batch[-1]}"
            for name in batch:
                graph.add_node(name, _parallel_node(name, domain_agents[name]))
                graph.add_edge(previous, name)
            graph.add_node(barrier, _join_nodes(batch, runtime.profile.rag_top_k))
            graph.add_edge(batch, barrier)
            previous = barrier

    graph.add_edge(previous, "grc")
    graph.add_edge("grc", "report")
    graph.add_edge("report", END)
    return graph.compile()


def run_workflow(
    target_scope: str,
    evidence: Evidence,
    *,
    profile: ProfileType | None = None,
    runtime: AgentRuntime | None = None,
) -> SecurityState:
    """Ejecuta una auditoría local y devuelve únicamente el estado público del grafo."""
    if not target_scope.strip() or not evidence.text.strip():
        raise ValueError("El alcance y la evidencia son obligatorios.")
    if evidence.kind not in EVIDENCE_LABELS or (evidence.kind == "iac" and not evidence.filename.strip()):
        raise ValueError("Indica un tipo de evidencia y, para IaC, un nombre de archivo compatibles.")
    if runtime is None:
        runtime = create_runtime(load_profile(profile))
    elif profile is not None and runtime.profile.name != profile:
        raise ValueError("El perfil solicitado debe coincidir con el perfil del runtime.")

    scope = runtime.aegisdoc.sanitize(target_scope, sensitivity="public")
    state = _initial_state(scope.sanitized_context, runtime.profile.name)
    state["redaction_log"] = [f"Alcance · {entry}" for entry in scope.redaction_log]
    graph = build_workflow(runtime, evidence)
    with tracing_context(enabled=False):
        return cast(SecurityState, graph.invoke(state, config={
            "max_concurrency": runtime.profile.max_concurrent_agents,
        }))
