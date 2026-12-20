"""Contratos de cierre del MVP en los dos perfiles."""
from copy import deepcopy
from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.report_agent import _literal
from src.graph import workflow
from src.graph.nodes import parallel_node
from src.graph.reducers import join_nodes
from src.runtime import dependencies
from src.runtime.profile_manager import load_profile
from src.services import report_service
from src.ui import ai_safety, grc


def test_existing_imports_share_implementations():
    assert workflow.create_runtime is dependencies.create_runtime
    assert dependencies.AgentRuntime is AgentRuntime
    assert _literal is report_service._literal


@pytest.mark.parametrize("profile", ["full", "lite"])
@pytest.mark.parametrize("view", [grc, ai_safety])
def test_views_share_runtime_factory(monkeypatch, view, profile):
    cfg = load_profile(profile, environ={})
    monkeypatch.setattr(view, "load_profile", lambda name: cfg if name == profile else None)
    client = Mock()
    store = Mock()
    monkeypatch.setattr(dependencies, "LLMClient", client)
    monkeypatch.setattr(dependencies, "ChromaStore", store)
    runtime = view._build_runtime(profile)
    assert runtime.profile is cfg
    client.assert_called_once_with(cfg, aegisdoc=runtime.aegisdoc)
    store.assert_called_once_with(profile=cfg)
    assert runtime.llm is client.return_value
    assert runtime.store is store.return_value


def test_provider_unavailable_still_preserves_store(monkeypatch):
    store = Mock()
    monkeypatch.setattr(dependencies, "LLMClient", Mock(side_effect=ValueError))
    monkeypatch.setattr(dependencies, "ChromaStore", store)
    runtime = workflow.create_runtime(load_profile("lite", environ={}))
    assert runtime.store is store.return_value
    assert runtime.llm is None


def test_parallel_merge_preserves_input_and_declared_order():
    state = workflow._initial_state("Documento", "full")
    state.update(artifacts={"report": "original"}, errors=["base"], retrieved_controls=["A"])
    first = dict(state, artifacts={"report": "updated"}, errors=["base", "one"],
                 redaction_log=["entry"], retrieved_controls=["B", "D"])
    second = dict(state, contains_sensitive_data=True, errors=["base", "two"],
                  redaction_log=["entry"], retrieved_controls=["C"])
    state.update(parallel_node("ai_safety", lambda _: second)(state))
    state.update(parallel_node("blue_team", lambda _: first)(state))
    before = deepcopy(state)
    merged = join_nodes(["blue_team", "ai_safety"], 3)(state)
    assert state == before
    assert merged == {
        "artifacts": {"report": "updated"}, "findings": [], "errors": ["base", "one", "two"],
        "redaction_log": ["entry"], "retrieved_controls": ["A", "B", "C"],
        "contains_sensitive_data": True,
    }


@pytest.mark.parametrize("names", [["blue_team", "ai_safety"], ["ai_safety", "blue_team"]])
def test_parallel_owned_deletion_and_collisions(names):
    state = workflow._initial_state("Documento", "full")
    state["artifacts"] = {"ai_safety_risk_classification": "previo", "blue_team_analysis": "base", "shared": "keep"}
    state["findings"] = [{"agent": "grc", "id": "a"}]
    for name in names:
        state[name + "_result"] = dict(
            state, findings=[*state["findings"], {"agent": name, "id": "a"}],
            artifacts={} if name == "ai_safety" else dict(
                state["artifacts"], ai_safety_risk_classification="ajeno",
            ),
        )
    merged = join_nodes(names, 3)(state)
    assert merged["artifacts"] == {"blue_team_analysis": "base", "shared": "keep"}
    assert [row["agent"] for row in merged["findings"]] == ["grc", *names]


def test_grc_view_keeps_distinct_rows_but_skips_inherited_copies(monkeypatch):
    first = {"id": "A", "agent": "grc", "title": "Uno"}
    second = dict(first, title="Dos")
    monkeypatch.setattr(grc.st, "session_state", {
        "workflow_last_state": {"findings": [first, second]},
        "grc_last_state": {"findings": [first.copy(), second.copy()]},
    })
    assert grc._collect_findings_from_session() == [first, second]
