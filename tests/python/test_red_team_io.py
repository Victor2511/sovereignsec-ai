from __future__ import annotations

import json
from pathlib import Path

from src.core_ai.contracts import EvidenceRef, FunctionResult, ReasoningLevel
from src.core_ai.reasoning import execute_reasoning
from src.red_team_io.scope import ScopeEngagement, load_scope_file
from src.red_team_io.validators import (
    ScopePolicy,
    is_host_in_scope,
    validate_command_wrapper,
    validate_result_gate,
)
from src.red_team_io.wrappers import WrapperSpec, run_authorized_wrapper


class DummyRunner:
    def __init__(self, result: FunctionResult) -> None:
        self.result = result

    def run_onnx(self, task: str, context: dict) -> FunctionResult:
        return self.result.model_copy(deep=True)

    def run_slm_or_local(self, task: str, context: dict, level: ReasoningLevel) -> FunctionResult:
        return self.result.model_copy(deep=True)

    def run_fallback_model(self, task: str, context: dict, model_name: str) -> FunctionResult:
        return self.result.model_copy(deep=True)


def _sample_engagement(authorized: bool = True) -> ScopeEngagement:
    policy = ScopePolicy.from_strings(
        cidrs=["10.10.0.0/24"],
        domains=["lab.local"],
        ports=[80, 443, 445],
        require_explicit_scope=True,
        blocked_commands=["rm -rf", "mimikatz"],
    )
    return ScopeEngagement(name="lab-eng", policy=policy, authorized=authorized)


def test_load_scope_file_json_and_target_check(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "name": "usb-lab",
                "authorized": True,
                "allowed_cidrs": ["192.168.56.0/24"],
                "allowed_domains": ["corp.internal"],
                "allowed_ports": [22, 445],
            }
        ),
        encoding="utf-8",
    )

    eng = load_scope_file(scope_file)
    assert eng.allows_target("192.168.56.10") == (True, None)
    assert eng.allows_target("api.corp.internal") == (True, None)
    assert eng.allows_target("8.8.8.8") == (False, "target_out_of_scope")
    assert is_host_in_scope("https://app.corp.internal:8443/login", eng.policy) is True


def test_wrapper_rejects_unauthorized_engagement() -> None:
    eng = _sample_engagement(authorized=False)
    spec = WrapperSpec(tool_name="nmap", executable="nmap", allowed_flags=frozenset({"-sV"}))

    res = run_authorized_wrapper(["nmap", "-sV", "10.10.0.5"], spec, eng, target="10.10.0.5")
    assert res.abstained is True
    assert res.abstention_reason == "engagement_not_authorized"


def test_wrapper_rejects_out_of_scope_target_and_disallowed_flag() -> None:
    eng = _sample_engagement(authorized=True)
    spec = WrapperSpec(tool_name="nmap", executable="nmap", allowed_flags=frozenset({"-sV"}))

    out_target = run_authorized_wrapper(["nmap", "-sV", "1.1.1.1"], spec, eng, target="1.1.1.1")
    assert out_target.abstained is True
    assert out_target.abstention_reason == "target_out_of_scope"

    bad_flag = run_authorized_wrapper(["nmap", "--script", "vuln", "10.10.0.5"], spec, eng, target="10.10.0.5")
    assert bad_flag.abstained is True
    assert bad_flag.abstention_reason == "flag_not_allowed:--script"


def test_wrapper_dry_run_and_command_validation() -> None:
    eng = _sample_engagement(authorized=True)
    spec = WrapperSpec(tool_name="nmap", executable="nmap", allowed_flags=frozenset({"-sn"}))

    ok_cmd, reason = validate_command_wrapper("nmap -sn 10.10.0.0/24", eng.policy)
    assert (ok_cmd, reason) == (True, None)

    bad_cmd, bad_reason = validate_command_wrapper("nmap -sn 10.10.0.5 && whoami", eng.policy)
    assert bad_cmd is False
    assert bad_reason == "shell_metacharacter_rejected"

    dry = run_authorized_wrapper(
        ["nmap", "-sn", "10.10.0.0/24"],
        spec,
        eng,
        target="10.10.0.10",
        dry_run=True,
    )
    assert dry.abstained is False
    assert dry.payload["dry_run"] is True


def test_reasoning_gate_rejects_secret_and_out_of_scope_payload() -> None:
    eng = _sample_engagement(authorized=True)

    secret_result = FunctionResult(
        function_name="analizar_evidencia",
        observed_facts=["AKIAIOSFODNN7EXAMPLE encontrada en log"],
        evidence_refs=[EvidenceRef(source="log", locator="auth.log:12")],
    )
    runner = DummyRunner(secret_result)
    gated = execute_reasoning(
        task="analizar_evidencia",
        context={},
        runner=runner,
        validator=lambda r: validate_result_gate(r, policy=eng.policy, require_refs_for_facts=True),
    )
    assert gated.abstained is True
    assert gated.abstention_reason == "secret_in_output"

    out_of_scope_result = FunctionResult(
        function_name="analizar_evidencia",
        observed_facts=["Escaneo detectado"],
        evidence_refs=[EvidenceRef(source="nmap", locator="scan.xml")],
        payload={"targets": ["172.16.0.10"], "ports": [445]},
    )
    gated_scope = execute_reasoning(
        task="analizar_evidencia",
        context={},
        runner=DummyRunner(out_of_scope_result),
        validator=lambda r: validate_result_gate(r, policy=eng.policy, require_refs_for_facts=True),
    )
    assert gated_scope.abstained is True
    assert gated_scope.abstention_reason == "target_out_of_scope"
