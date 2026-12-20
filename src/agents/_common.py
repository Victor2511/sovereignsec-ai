"""Consultas RAG, inferencia y actualizaciones de estado compartidas por los agentes."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING

from src.intelligence.llm import ExternalInferenceBlocked, InferenceError, LLMClient
from src.intelligence.llm.routing import DocumentRoute
from src.intelligence.rag import build_prompt, clip_utf8, merge_controls, retrieve_controls
from src.privacy.aegisdoc import AegisDoc, Sensitivity
from src.runtime.profile_manager import RuntimeProfile
from src.skills import SkillExecutor, load_executor
from src.state.security_state import Finding, SecurityState, merge_findings

if TYPE_CHECKING:
    from src.memory.chroma_store import ChromaStore


@dataclass(frozen=True, kw_only=True)
class AgentRuntime:
    profile: RuntimeProfile
    store: ChromaStore
    llm: LLMClient | None
    aegisdoc: AegisDoc = field(default_factory=AegisDoc)
    document_route: DocumentRoute | None = None

    def analyze_document(self, agent, sensitive, artifacts, errors):
        route = self.document_route
        if route is None:
            return
        key = f"{agent}_analysis"
        artifacts.pop(key, None)
        artifacts.pop(f"{agent}_provider", None)
        try:
            text = route.analyze(agent, sensitive=sensitive)
            clean = self.aegisdoc.sanitize(text, sensitivity="internal").sanitized_context
            artifacts[key] = clip_utf8(clean, self.profile.max_context_tokens // 2)
            artifacts[f"{agent}_provider"] = route.provider
        except (InferenceError, ExternalInferenceBlocked, ValueError):
            errors.append(f"{agent}: inferencia documental no disponible.")

    @cached_property
    def document_skills(self) -> SkillExecutor:
        """Comparte una misma configuración durante la vida del runtime."""
        return load_executor()

    def complete(
        self,
        state: SecurityState,
        *,
        agent: str,
        query: str,
        findings: list[Finding],
        sensitivity: Sensitivity = "internal",
        summarize_all: bool = False,
        analyst_guidance: str = "",
    ) -> SecurityState:
        if state["profile"] != self.profile.name:
            raise ValueError("El perfil del estado debe coincidir con el perfil del agente.")

        scope_result = self.aegisdoc.sanitize(state["target_scope"], sensitivity="public")
        context_result = self.aegisdoc.sanitize(state["sanitized_context"], sensitivity="public")

        def sanitize(text: str) -> str:
            return self.aegisdoc.sanitize(text, sensitivity=sensitivity).sanitized_context

        controls = retrieve_controls(
            self.store, query, aegisdoc=self.aegisdoc, top_k=self.profile.rag_top_k, sensitivity=sensitivity,
        )
        previous = [sanitize(control) for control in state["retrieved_controls"]]
        updated: SecurityState = {
            **state,
            "target_scope": scope_result.sanitized_context,
            "sanitized_context": context_result.sanitized_context,
            "contains_sensitive_data": (
                state["contains_sensitive_data"]
                or scope_result.contains_sensitive_data
                or context_result.contains_sensitive_data
            ),
            "redaction_log": list(dict.fromkeys([
                *state["redaction_log"], *scope_result.redaction_log, *context_result.redaction_log,
            ])),
            "retrieved_controls": merge_controls(
                previous, controls, summarize_all=summarize_all, top_k=self.profile.rag_top_k,
            ),
            "findings": merge_findings(state["findings"], findings),
            "artifacts": dict(state["artifacts"]),
            "errors": list(state["errors"]),
        }
        if self.document_route is not None:
            self.analyze_document(agent, updated["contains_sensitive_data"], updated["artifacts"], updated["errors"])
            return updated
        source = updated["findings"] if summarize_all else findings
        input_budget = max(1, self.profile.max_context_tokens // 2)
        prompt = build_prompt(
            query=query, sanitized_scope=scope_result.sanitized_context, findings=source,
            controls=controls, analyst_guidance=analyst_guidance, sanitize=sanitize, input_budget=input_budget,
        )
        artifact = f"{agent}_analysis"
        updated["artifacts"].pop(artifact, None)
        updated["artifacts"].pop(f"{agent}_provider", None)
        try:
            if self.llm is None:
                raise InferenceError("No hay cliente de inferencia configurado.")
            answer = self.llm.generate(prompt, sensitivity=sensitivity)
        except (InferenceError, ExternalInferenceBlocked, ValueError):
            updated["errors"].append(f"{agent}: inferencia no disponible.")
        else:
            updated["artifacts"][artifact] = clip_utf8(sanitize(answer), input_budget)
            if isinstance(self.llm, LLMClient):
                updated["artifacts"][f"{agent}_provider"] = "ollama"
        return updated
