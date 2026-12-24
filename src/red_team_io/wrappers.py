from __future__ import annotations

import hashlib
import subprocess
import time
from dataclasses import dataclass
from typing import Literal, Sequence

from src.core_ai.contracts import FunctionResult, ReasoningLevel
from .scope import ScopeEngagement
from .validators import validate_command_wrapper


@dataclass(frozen=True)
class WrapperSpec:
    tool_name: str
    executable: str
    allowed_flags: frozenset[str]
    timeout_seconds: float = 30.0
    max_output_chars: int = 16_000


def _validate_argv(argv: Sequence[str], spec: WrapperSpec) -> tuple[bool, str | None]:
    if not argv:
        return False, "empty_argv"

    exe_name = argv[0].split("/")[-1].split("\\")[-1].lower()
    expected_exe = spec.executable.lower()
    if exe_name != expected_exe and exe_name != f"{expected_exe}.exe":
        return False, "executable_not_allowed"

    for token in argv[1:]:
        if token.startswith("-"):
            flag = token.split("=", 1)[0]
            if flag not in spec.allowed_flags:
                return False, f"flag_not_allowed:{flag}"

    return True, None


def run_authorized_wrapper(
    argv: Sequence[str],
    spec: WrapperSpec,
    engagement: ScopeEngagement,
    target: str | None = None,
    profile: Literal["full", "lite"] = "full",
    dry_run: bool = False,
) -> FunctionResult:
    """Ejecuta un binario autorizado con shell=False, validación de alcance y fail-closed."""
    if not engagement.authorized:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason="engagement_not_authorized",
        )

    if target is not None:
        ok_target, target_reason = engagement.allows_target(target)
        if not ok_target:
            return FunctionResult(
                function_name="red_team_wrapper",
                profile=profile,
                level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
                abstained=True,
                abstention_reason=target_reason or "target_out_of_scope",
            )

    ok_argv, argv_reason = _validate_argv(argv, spec)
    if not ok_argv:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason=argv_reason or "invalid_argv",
        )

    cmd_preview = " ".join(argv)
    ok_cmd, cmd_reason = validate_command_wrapper(cmd_preview, engagement.policy)
    if not ok_cmd:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason=cmd_reason or "command_rejected",
        )

    if dry_run:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=[f"Dry-run validado para {spec.tool_name}: {cmd_preview}"],
            payload={"dry_run": True, "argv": list(argv), "engagement": engagement.name},
        )

    started = time.perf_counter()
    try:
        completed = subprocess.run(
            list(argv),
            shell=False,
            capture_output=True,
            text=True,
            timeout=spec.timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason="executable_not_found",
        )
    except subprocess.TimeoutExpired:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason="wrapper_timeout",
        )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    stdout = (completed.stdout or "")[: spec.max_output_chars]
    stderr = (completed.stderr or "")[: spec.max_output_chars]
    output_sha256 = hashlib.sha256(stdout.encode("utf-8", errors="replace")).hexdigest()

    if completed.returncode != 0:
        return FunctionResult(
            function_name="red_team_wrapper",
            profile=profile,
            level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            abstained=True,
            abstention_reason=f"nonzero_exit_{completed.returncode}",
            counter_evidence=[stderr] if stderr else [],
            payload={
                "tool": spec.tool_name,
                "returncode": completed.returncode,
                "elapsed_ms": elapsed_ms,
                "output_sha256": output_sha256,
            },
        )

    return FunctionResult(
        function_name="red_team_wrapper",
        profile=profile,
        level_used=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        observed_facts=[
            f"{spec.tool_name} completado con código 0 en {elapsed_ms} ms (sha256={output_sha256[:12]})."
        ],
        payload={
            "tool": spec.tool_name,
            "argv": list(argv),
            "returncode": completed.returncode,
            "elapsed_ms": elapsed_ms,
            "output_sha256": output_sha256,
            "stdout": stdout,
            "stderr": stderr,
            "engagement": engagement.name,
        },
    )
