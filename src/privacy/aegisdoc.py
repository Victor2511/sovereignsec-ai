"""Clasificación heurística y redacción de texto antes de usarlo como contexto."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
import re
from typing import Literal

import yaml

from src.state.security_state import PrivacyContext

Sensitivity = Literal["public", "internal", "confidential", "forensic"]
EntityVerifier = Callable[[str, str], bool]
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

_IPV4_ANY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_ANY_RE = re.compile(r"\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b", re.IGNORECASE)

_FRAMEWORK_CODE_RE = re.compile(
    r"\b(?:"
    r"NIST(?:\s+CSF(?:\s+2\.0)?)?|"
    r"ISO(?:/IEC)?\s*\d+(?::\d{4})?|"
    r"OWASP(?:\s+LLM(?:\s+Top\s+10)?)?(?:\s*:\s*\d{4})?|"
    r"LLM\d{2}(?::\d{4})?|"
    r"(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}|"
    r"A\.\d+(?:\.\d+){1,3}"
    r")\b",
    re.IGNORECASE,
)

_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?!\w)"
)
_CASE_PREFIX_RE = re.compile(
    r"\b(?:asunto|expediente|exp\.?|radicado|causa|n[°oº]?\.?)\s*[:#-]?\s*(?:[A-Z0-9]+[-/]+)*$",
    re.IGNORECASE,
)

_ADDRESS_RE = re.compile(
    r"[\"“']?\b(?:av(?:enida|\.)?|calle|cll\.?|urb(?:anizaci[oó]n|\.)?|sector|quinta|qta\.?|"
    r"edif(?:icio|\.)?|edf\.?|piso|apto\.?|apartamento|carrera|cra\.?|diagonal|transversal|"
    r"barrio|parcelamiento|residencias|res\.?)\s+"
    r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9°º.,#\-/“”\"'\n ]{3,180}?"
    r"(?=(?:[.;]\s|\n\s*\n|$|[\"”']\s*;|;\s*y\s+a\s+todas|a\s+darse\s+por\s+citados|"
    r"dentro\s+de\s+las|a\s+los\s+fines|quien\s+en\s+vida))",
    re.IGNORECASE,
)

_TITLED_NAME_RE = re.compile(
    r"\b(?:ciudadan[oa]|dr(?:a|\.)?|lic(?:do|da|\.)?|ing(?:enier[oa]|\.)?|abg(?:do|da|\.)?|"
    r"sr(?:a|\.)?|prof(?:a|\.)?|titular|paciente|usuario|nombre)\s+"
    r"([A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+(?:\s+(?:de|del|la|las|los|y|[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+)){1,4})",
)

_ALLCAPS_NAME_RE = re.compile(
    r"\b(?:SUCESI[OÓ]N\s+)?([A-ZÁÉÍÓÚÜÑ]{2,}(?:\s+(?:DE|DEL|LA|LAS|LOS|Y|[A-ZÁÉÍÓÚÜÑ]{2,})){1,4})\b"
)

_ORG_STOPWORDS = {
    "REPÚBLICA BOLIVARIANA DE VENEZUELA",
    "PODER",
    "PODER JUDICIAL",
    "PODER PÚBLICO",
    "TRIBUNAL SUPREMO DE JUSTICIA",
    "CIRCUNSCRIPCIÓN JUDICIAL",
    "ÁREA METROPOLITANA DE CARACAS",
    "DIOS Y FEDERACIÓN",
    "LA JUEZ",
    "EDICTO",
    "ASUNTO",
    "DESALOJO",
    "LOCAL COMERCIAL",
    "OWASP",
    "OWASP LLM",
    "OWASP LLM TOP 10",
    "NIST",
    "NIST CSF",
    "NIST CSF 2.0",
    "ISO",
    "ISO IEC",
    "ISO/IEC",
    "OBSERVADO",
    "HIPÓTESIS",
    "KILL CHAIN",
    "MITRE ATT&CK",
    "RED TEAM",
    "BLUE TEAM",
    "PENTEST-CODER",
}

_PRIVATE_NETWORKS = tuple(
    IPv4Network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
    )
)
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9a-f:.]{2,45}(?![\w:.])", re.IGNORECASE)
_IPV6_UNIQUE_LOCAL = IPv6Network("fc00::/7")
_CONNECTOR_GAP_RE = re.compile(r"^(?:[\s,;/\-–—]|y|de|del|la|las|los)+$", re.IGNORECASE)


def _is_internal_ipv6(value: str) -> bool:
    try:
        address = IPv6Address(value)
    except ValueError:
        return False
    if address.ipv4_mapped is not None:
        return any(address.ipv4_mapped in network for network in _PRIVATE_NETWORKS)
    return address.is_link_local or address.is_loopback or address in _IPV6_UNIQUE_LOCAL


def _overlaps_ip_token(text: str, start: int, end: int) -> bool:
    window_start = max(0, start - 16)
    window_end = min(len(text), end + 16)
    window = text[window_start:window_end]
    for pattern in (_IPV4_ANY_RE, _IPV6_ANY_RE):
        for match in pattern.finditer(window):
            m_start = window_start + match.start()
            m_end = window_start + match.end()
            if start < m_end and end > m_start:
                return True
    return False


def _overlaps_framework_code(text: str, start: int, end: int) -> bool:
    window_start = max(0, start - 24)
    window_end = min(len(text), end + 24)
    window = text[window_start:window_end]
    for match in _FRAMEWORK_CODE_RE.finditer(window):
        m_start = window_start + match.start()
        m_end = window_start + match.end()
        if start < m_end and end > m_start:
            return True
    return False


def _looks_like_phone(candidate: str, full_text: str = "", start: int = 0) -> bool:
    if "." in candidate or ":" in candidate:
        return False
    digits = re.sub(r"\D", "", candidate)
    if len(digits) < 7 or len(digits) > 15:
        return False
    if re.fullmatch(r"\d{8}", digits) and ("-" not in candidate and " " not in candidate and "+" not in candidate):
        return False
    if re.fullmatch(r"(?:19|20)\d{2}-\d{4,8}", candidate.strip()):
        return False
    if full_text:
        end = start + len(candidate)
        if _overlaps_ip_token(full_text, start, end):
            return False
        prefix = full_text[max(0, start - 32) : start]
        if _CASE_PREFIX_RE.search(prefix):
            return False
    return True


@dataclass(frozen=True, slots=True)
class RedactionResult:
    sanitized_context: str
    sensitivity: Sensitivity
    redaction_log: tuple[str, ...]
    redaction_counts: tuple[tuple[str, int], ...] = ()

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
    def __init__(
        self,
        policy_path: Path = DEFAULT_POLICY,
        *,
        entity_verifier: EntityVerifier | None = None,
    ) -> None:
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

        extra = policy.get("extra_redactions") if isinstance(policy.get("extra_redactions"), dict) else {}
        self._extra_markers: dict[str, str] = {
            "phone": extra.get("phone", "[REDACTED_PHONE]"),
            "address": extra.get("address", "[REDACTED_ADDRESS]"),
            "person_name": extra.get("person_name", "[REDACTED_PERSON]"),
        }
        self._entity_verifier = entity_verifier

    def _marker_for(self, kind: str) -> str:
        if kind == "ipv6_internal":
            return self._replacements["ipv4_private"]
        if kind in self._replacements:
            return self._replacements[kind]
        return self._extra_markers.get(kind, "[REDACTED]")

    def _should_redact_entity(self, candidate: str, text: str, start: int, end: int) -> bool:
        if self._entity_verifier is None:
            return True
        snippet = text[max(0, start - 80) : min(len(text), end + 80)]
        try:
            return bool(self._entity_verifier(candidate, snippet))
        except Exception:
            return True

    def sanitize(
        self,
        text: str,
        *,
        sensitivity: Sensitivity = "internal",
        preserve_network_addresses: bool = False,
        allow_private_ips: bool = False,
        redact_names: bool = True,
        redact_addresses: bool = True,
        redact_phones: bool = True,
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

        if redact_phones:
            for match in _PHONE_RE.finditer(text):
                if _overlaps_ip_token(text, match.start(), match.end()):
                    continue
                if _looks_like_phone(match.group(), text, match.start()):
                    matches.append((match.start(), match.end(), "phone"))

        if redact_addresses:
            for match in _ADDRESS_RE.finditer(text):
                candidate = match.group().strip()
                if self._should_redact_entity(candidate, text, match.start(), match.end()):
                    matches.append((match.start(), match.end(), "address"))

        if redact_names:
            for match in _TITLED_NAME_RE.finditer(text):
                name_group = match.group(1)
                start, end = match.start(1), match.end(1)
                if (
                    name_group
                    and name_group.upper() not in _ORG_STOPWORDS
                    and not _overlaps_framework_code(text, start, end)
                    and self._should_redact_entity(name_group, text, start, end)
                ):
                    matches.append((start, end, "person_name"))

            for match in _ALLCAPS_NAME_RE.finditer(text):
                full_match = match.group(0).strip()
                upper_match = full_match.upper()
                start, end = match.start(0), match.end(0)
                tail = text[end : end + 12].lstrip().upper()
                if re.fullmatch(r"HTTP (?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)", full_match) and re.match(
                    r"/ [1-5][0-9]{2}\b", tail
                ):
                    continue
                if (
                    upper_match in _ORG_STOPWORDS
                    or upper_match.startswith("PODER ")
                    or tail.startswith("JUDICIAL")
                    or _overlaps_framework_code(text, start, end)
                    or any(
                        stop in upper_match
                        for stop in ("CIRCUNSCRIPCIÓN", "TRIBUNAL", "REPÚBLICA", "MUNICIPIO")
                    )
                ):
                    continue
                if self._should_redact_entity(full_match, text, start, end):
                    matches.append((start, end, "person_name"))

        spans: list[tuple[int, int, str]] = []
        for start, end, name in sorted(matches, key=lambda m: (m[0], -m[1])):
            if spans and start < spans[-1][1]:
                previous_start, previous_end, previous_name = spans[-1]
                spans[-1] = (previous_start, max(previous_end, end), previous_name)
            else:
                spans.append((start, end, name))

        merged_spans: list[tuple[int, int, str]] = []
        for start, end, name in spans:
            if merged_spans:
                prev_start, prev_end, prev_name = merged_spans[-1]
                gap = text[prev_end:start]
                if prev_name == name and _CONNECTOR_GAP_RE.fullmatch(gap):
                    merged_spans[-1] = (prev_start, end, prev_name)
                    continue
            merged_spans.append((start, end, name))
        spans = merged_spans

        parts: list[str] = []
        counts: Counter[str] = Counter()
        cursor = 0
        for start, end, name in spans:
            marker = self._marker_for(name)
            parts.extend((text[cursor:start], marker))
            counts[name] += 1
            cursor = end
        parts.append(text[cursor:])

        all_markers = (*self._replacements.values(), *self._extra_markers.values())
        previously_redacted = any(marker in text for marker in all_markers)
        non_ip_hits = {k: v for k, v in counts.items() if k not in ("ipv4_private", "ipv6_internal")}
        has_sensitive_hits = bool(non_ip_hits) or (bool(counts) and not allow_private_ips)
        if (has_sensitive_hits or previously_redacted) and sensitivity not in ("forensic", "public"):
            sensitivity = "confidential"

        return RedactionResult(
            sanitized_context="".join(parts),
            sensitivity=sensitivity,
            redaction_log=tuple(f"{name}: {count}" for name, count in counts.items()),
            redaction_counts=tuple(counts.items()),
        )