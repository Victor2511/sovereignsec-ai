"""Consolidación determinista de ramas en el orden del grafo."""

from typing import NotRequired, cast

from src.intelligence.rag import interleave_controls
from src.state.security_state import SecurityState, merge_findings


class _ParallelState(SecurityState):
    red_team_result: NotRequired[SecurityState]
    blue_team_result: NotRequired[SecurityState]
    cloud_sec_result: NotRequired[SecurityState]
    ai_safety_result: NotRequired[SecurityState]


def join_nodes(names: list[str], top_k: int):
    def merge(state: _ParallelState) -> dict:
        original_artifacts = state["artifacts"]
        findings = list(state["findings"])
        artifacts = dict(original_artifacts)
        errors = list(state["errors"])
        redactions = list(state["redaction_log"])
        controls = [state["retrieved_controls"]]
        sensitive = state["contains_sensitive_data"]
        results = cast(dict[str, SecurityState], state)
        for name in names:
            result = results[f"{name}_result"]
            findings = merge_findings(findings, result["findings"])
            # Una rama solo puede retirar salidas de su propio espacio de nombres.
            for key in original_artifacts.keys() - result["artifacts"].keys():
                if key.startswith(f"{name}_"):
                    artifacts.pop(key, None)
            for key, value in result["artifacts"].items():
                if value == original_artifacts.get(key):
                    continue
                if not any(key.startswith(f"{other}_") for other in names if other != name):
                    artifacts[key] = value
            errors.extend(result["errors"])
            redactions.extend(result["redaction_log"])
            controls.append(result["retrieved_controls"])
            sensitive |= result["contains_sensitive_data"]
        return {
            "findings": findings,
            "artifacts": artifacts,
            "errors": list(dict.fromkeys(errors)),
            "redaction_log": list(dict.fromkeys(redactions)),
            "contains_sensitive_data": sensitive,
            "retrieved_controls": interleave_controls(controls, top_k=top_k),
        }

    return merge
