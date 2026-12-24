from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlparse

from src.core_ai.contracts import FunctionResult

_DANGEROUS_SHELL_TOKENS: tuple[str, ...] = (
    ";",
    "&&",
    "||",
    "`",
    "$(",
    "\n",
    "\r",
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class ScopePolicy:
    """Alcance autorizado para verificaciones defensivas/ofensivas."""

    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    require_explicit_scope: bool = True
    blocked_commands: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_strings(
        cls,
        cidrs: Iterable[str] = (),
        domains: Iterable[str] = (),
        ports: Iterable[int] = (),
        require_explicit_scope: bool = True,
        blocked_commands: Iterable[str] = (),
    ) -> ScopePolicy:
        parsed_nets = tuple(ipaddress.ip_network(c, strict=False) for c in cidrs)
        norm_domains = tuple(d.strip().lower().lstrip("*.") for d in domains if d.strip())
        norm_ports = tuple(sorted({int(p) for p in ports}))
        norm_blocked = tuple(cmd.strip().lower() for cmd in blocked_commands if cmd.strip())
        return cls(
            allowed_cidrs=parsed_nets,
            allowed_domains=norm_domains,
            allowed_ports=norm_ports,
            require_explicit_scope=require_explicit_scope,
            blocked_commands=norm_blocked,
        )


def is_ip_in_scope(ip_str: str, policy: ScopePolicy) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in policy.allowed_cidrs)


def is_host_in_scope(target: str, policy: ScopePolicy) -> bool:
    candidate = target.strip().lower()
    if "://" in candidate:
        candidate = urlparse(candidate).hostname or ""
    candidate = candidate.strip("[]")
    if not candidate:
        return False

    if is_ip_in_scope(candidate, policy):
        return True

    return any(
        candidate == domain or candidate.endswith(f".{domain}")
        for domain in policy.allowed_domains
    )


def validate_command_wrapper(command: str, policy: ScopePolicy) -> tuple[bool, str | None]:
    stripped = command.strip()
    if not stripped:
        return False, "empty_command"

    lowered = stripped.lower()
    if any(token in stripped for token in _DANGEROUS_SHELL_TOKENS):
        return False, "shell_metacharacter_rejected"

    if any(pattern.search(stripped) for pattern in _SECRET_PATTERNS):
        return False, "secret_leak_detected"

    if any(blocked in lowered for blocked in policy.blocked_commands):
        return False, "blocked_command_policy"

    if policy.require_explicit_scope and not (policy.allowed_cidrs or policy.allowed_domains):
        return False, "missing_scope_policy"

    return True, None


def validate_result_gate(
    result: FunctionResult,
    policy: ScopePolicy | None = None,
    require_refs_for_facts: bool = False,
) -> tuple[bool, str | None]:
    """Compuerta determinista compatible con execute_reasoning(..., validator=...)."""
    if result.abstained:
        return False, result.abstention_reason or "already_abstained"

    if not result.observed_facts:
        return False, "missing_observed_facts"

    if require_refs_for_facts and not result.evidence_refs:
        return False, "missing_evidence_refs"

    joined = "\n".join(
        [*result.observed_facts, *result.hypotheses, *result.counter_evidence]
    )
    if any(pattern.search(joined) for pattern in _SECRET_PATTERNS):
        return False, "secret_in_output"

    if policy is not None:
        targets = result.payload.get("targets", [])
        if isinstance(targets, list):
            for t in targets:
                if not is_host_in_scope(str(t), policy):
                    return False, "target_out_of_scope"

        ports = result.payload.get("ports", [])
        if policy.allowed_ports and isinstance(ports, list):
            allowed = set(policy.allowed_ports)
            if any(int(p) not in allowed for p in ports):
                return False, "port_out_of_scope"

    return True, None
