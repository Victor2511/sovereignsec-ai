"""Clasificación heurística y redacción de texto antes de usarlo como contexto."""

import re
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from typing import Literal

import yaml

from src.state.security_state import PrivacyContext

Sensitivity = Literal["public", "internal", "confidential", "forensic"]
DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "config" / "policies.yaml"

_PATTERNS = {
    "private_key": re.compile(
        r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"
        r".*?(?:-----END (?P=kind)-----|\Z)",
        re.DOTALL,
    ),
    "api_key_or_token": re.compile(
        r"""["']?\b(?:api[-_ ]?key|[a-z0-9]+[_-](?:api[_-]?key|token|password|secret)|"""
        r"""(?:access[-_ ]?|refresh[-_ ]?|auth[-_ ]?)token|client[-_ ]?secret|password|passwd)"""
        r"""["']?\s*[:=]\s*(?:\x22[^\x22\r\n]*\x22|'[^'\r\n]*'|[^\s,;}\]]+)"""
        r"""|\bbearer[ \t]+[A-Za-z0-9._~+/\-=]+"""
        r"""|\b(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?basic[ \t]+[A-Za-z0-9+/=]+"""
        r"""|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"""
        r"""|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|"""
        r"""sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"""
        r"""|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b""",
        re.IGNORECASE,
    ),
    "email": re.compile(r"[\w.!#$%&'*+/=?^_{}|~-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,}", re.UNICODE),
    "ipv4_private": re.compile(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\d|\.[0-9])"),
    "cedula_ve": re.compile(r"\b[VE][ -]*[0-9]{6,9}\b|\b[VE][ -]*[0-9]{1,3}(?:\.[0-9]{3}){2}\b", re.IGNORECASE),
}
_PRIVATE_NETWORKS = tuple(
    IPv4Network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10")
)
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9a-f:.]{2,45}(?![\w:.])", re.IGNORECASE)
_IPV6_UNIQUE_LOCAL = IPv6Network("fc00::/7")


def _is_internal_ipv6(value: str) -> bool:
    try:
        address = IPv6Address(value)
    except ValueError:
        return False
    if address.ipv4_mapped is not None:
        return any(address.ipv4_mapped in network for network in _PRIVATE_NETWORKS)
    return address.is_link_local or address.is_loopback or address in _IPV6_UNIQUE_LOCAL


@dataclass(frozen=True, slots=True)
class RedactionResult:
    sanitized_context: str
    sensitivity: Sensitivity
    redaction_log: tuple[str, ...]

    @property
    def contains_sensitive_data(self) -> bool:
        return self.sensitivity != "public"

    def as_state_update(self) -> PrivacyContext:
        return {
            "sanitized_context": self.sanitized_context,
            "contains_sensitive_data": self.contains_sensitive_data,
            "redaction_log": list(self.redaction_log),
        }


class AegisDoc:
    def __init__(self, policy_path: Path = DEFAULT_POLICY) -> None:
        document = yaml.safe_load(policy_path.read_text(encoding="utf-8-sig"))
        policy = document.get("aegisdoc") if isinstance(document, dict) else None
        if not isinstance(policy, dict) or policy.get("block_external_api_on_sensitive") is not True:
            raise ValueError("AegisDoc requiere el bloqueo de la API externa para datos sensibles.")
        rules = policy.get("redact_patterns")
        if not isinstance(rules, list):
            raise ValueError("Falta aegisdoc.redact_patterns en policies.yaml.")

        self._replacements: dict[str, str] = {}
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("Regla de redacción inválida.")
            name, marker = rule.get("name"), rule.get("replacement")
            if not isinstance(name, str) or name not in _PATTERNS or name in self._replacements:
                raise ValueError("Regla de redacción desconocida o duplicada.")
            if not isinstance(marker, str) or re.fullmatch(r"\[[A-Z_]+\]", marker) is None:
                raise ValueError("Marcador de redacción inválido.")
            self._replacements[name] = marker
        if self._replacements.keys() != _PATTERNS.keys():
            raise ValueError("Faltan reglas de redacción obligatorias.")

    def sanitize(
        self, text: str, *, sensitivity: Sensitivity = "internal", preserve_network_addresses: bool = False,
    ) -> RedactionResult:
        if sensitivity not in ("public", "internal", "confidential", "forensic"):
            raise ValueError("Clasificación de sensibilidad desconocida.")
        matches: list[tuple[int, int, str]] = []
        for name, pattern in _PATTERNS.items():
            if name == "ipv4_private" and preserve_network_addresses:
                continue
            for match in pattern.finditer(text):
                if name == "ipv4_private":
                    try:
                        address = IPv4Address(match.group())
                    except ValueError:
                        continue
                    if not any(address in network for network in _PRIVATE_NETWORKS):
                        continue
                matches.append((match.start(), match.end(), name))

        for match in (() if preserve_network_addresses else _IPV6_CANDIDATE.finditer(text)):
            candidate = match.group().rstrip(".")
            if ":" in candidate and _is_internal_ipv6(candidate):
                matches.append((match.start(), match.start() + len(candidate), "ipv6_internal"))

        # Une coincidencias superpuestas para no dejar fragmentos del original.
        spans: list[tuple[int, int, str]] = []
        for start, end, name in sorted(matches, key=lambda match: (match[0], -match[1])):
            if spans and start < spans[-1][1]:
                previous_start, previous_end, previous_name = spans[-1]
                spans[-1] = (previous_start, max(previous_end, end), previous_name)
            else:
                spans.append((start, end, name))

        parts: list[str] = []
        counts: Counter[str] = Counter()
        cursor = 0
        for start, end, name in spans:
            marker = self._replacements["ipv4_private" if name == "ipv6_internal" else name]
            parts.extend((text[cursor:start], marker))
            counts[name] += 1
            cursor = end
        parts.append(text[cursor:])
        previously_redacted = any(marker in text for marker in self._replacements.values())
        if (spans or previously_redacted) and sensitivity != "forensic":
            sensitivity = "confidential"
        return RedactionResult(
            sanitized_context="".join(parts),
            sensitivity=sensitivity,
            redaction_log=tuple(f"{name}: {count}" for name, count in counts.items()),
        )
