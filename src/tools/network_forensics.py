"""Correlación determinista de eventos y extracción pasiva de indicadores."""

import csv
import json
import re
from collections import Counter, defaultdict
from itertools import chain
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import Finding
from src.tools._findings import FindingRule

AUTH_FAILURE_THRESHOLD = 5
EGRESS_BYTES_THRESHOLD = 50 * 1024 * 1024
PORT_SCAN_THRESHOLD = 10
_DST_PORT = re.compile(r'\b(?:dst_port|destination\.port)["\']?\s*[:=]\s*["\']?([0-9]{1,5})\b', re.I)
_UNUSUAL_TLDS = {"onion", "zip", "mov", "top", "xyz"}
_ADDRESS = re.compile(r"(?<![\w:.])[0-9a-f:.]{2,45}(?![\w:.])", re.IGNORECASE)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})(?![\w.-])",
    re.IGNORECASE | re.ASCII,
)
_AUTH_FAILURE = re.compile(
    r"\b(?:failed password|(?:failed|invalid) (?:login|logon)|auth(?:entication)?[ _-]+fail(?:ed|ure)?"
    r"|logon-failed|login[_ -]failed)\b", re.IGNORECASE,
)
_SRC = re.compile(r'\b(?:src(?:_ip)?|source(?:_ip|\.ip)?)["\']?\s*[:=]\s*["\']?([0-9a-f:.]+)', re.IGNORECASE)
_DST = re.compile(
    r'\b(?:dst(?:_ip)?|destination(?:_ip|\.ip)?)["\']?\s*[:=]\s*["\']?([0-9a-f:.]+)', re.IGNORECASE,
)
_BYTES_OUT = re.compile(r'\b(?:bytes_out|bytes_sent|source\.bytes)["\']?\s*[:=]\s*["\']?([0-9]{1,18})\b', re.IGNORECASE)
_DOMAIN_FIELD = re.compile(
    r'\b(?:domain|qname|query|host|hostname|url)["\']?\s*[:=]\s*["\']?(?:https?://)?([^ :"\'/?;,#}\]]+)',
    re.IGNORECASE,
)
_SUSPICIOUS = re.compile(
    r'\b(?:verdict|reputation|classification)["\']?\s*[:=]\s*["\']?(?:suspicious|malicious)\b',
    re.IGNORECASE,
)
_BRUTE_FORCE = FindingRule(
    "soc-auth-failures", "medium", "Fallos de autenticación repetidos",
    "Una o más fuentes superaron el umbral de fallos en los eventos examinados.",
    "Correlacionar con autenticaciones exitosas y aplicar límites de intentos según la política.",
    ("ISO/IEC 27001", "NIST CSF 2.0"),
)
_EXFILTRATION = FindingRule(
    "soc-high-egress", "high", "Volumen de egreso externo elevado",
    "Se observaron transferencias de gran volumen a destinos públicos en los registros.",
    "Verificar si las transferencias estaban autorizadas y contrastarlas con la línea base.",
    ("ISO/IEC 27001", "NIST CSF 2.0"),
)
_SUSPICIOUS_DOMAINS = FindingRule(
    "soc-suspicious-domain", "medium", "Dominios señalados por la telemetría",
    "Los registros marcaron dominios o mostraron sufijos que requieren revisión.",
    "Correlacionar los dominios con telemetría DNS y los activos afectados.",
    ("NIST CSF 2.0",),
)
_PORT_SCAN = FindingRule(
    "soc-port-scan", "medium", "Posible barrido de puertos",
    "Se observaron múltiples puertos de destino para un mismo par de direcciones.",
    "Comprobar el origen, el intervalo de observación y si la actividad estaba autorizada.",
    ("NIST CSF 2.0", "ISO/IEC 27001"),
)


@dataclass(frozen=True)
class NetworkAnalysis:
    external_ips: tuple[str, ...]
    suspicious_domains: tuple[str, ...]
    findings: list[Finding]


def _address(value: str) -> IPv4Address | IPv6Address | None:
    if "." not in value and ":" not in value:
        return None
    if "." in value and value.count(":") == 1:
        value = value.partition(":")[0]
    try:
        return ip_address(value.rstrip("."))
    except ValueError:
        return None


def _public(address: IPv4Address | IPv6Address) -> bool:
    return address.is_global and not address.is_multicast


def normalize_domain(value: str) -> str | None:
    domain = value.lower().rstrip(".")
    return domain if len(domain) <= 253 and _DOMAIN.fullmatch(domain) else None


def is_suspicious_domain(domain: str) -> bool:
    return domain.rsplit(".", 1)[-1] in _UNUSUAL_TLDS


def _normalize_record(record: dict) -> str:
    # Alias de Zeek, Suricata EVE y esquemas ECS, con soporte de campos anidados.
    def field(*keys):
        for key in keys:
            value = record.get(key)
            if value is None and "." in key:
                parent, _, child = key.partition(".")
                nested = record.get(parent)
                value = nested.get(child) if isinstance(nested, dict) else None
            if isinstance(value, (str, int)) and value != "-":
                return value
        return ""

    fields = {
        "src_ip": field("src_ip", "src", "source_ip", "source.ip", "id.orig_h"),
        "dst_ip": field("dst_ip", "dst", "dest_ip", "destination_ip", "destination.ip", "id.resp_h"),
        "dst_port": field("dst_port", "dest_port", "destination.port", "id.resp_p"),
        "bytes_out": field("bytes_out", "bytes_sent", "source.bytes", "orig_bytes", "flow.bytes_toserver"),
        "domain": field("domain", "query", "qname", "dns.rrname", "http.hostname"),
        "verdict": field("verdict", "classification", "reputation"),
        "event": field("event", "event_type"),
    }
    outcome = field("event.outcome", "outcome")
    action = field("event.action", "action", "event.category")
    message = field("message", "msg")
    if outcome == "failure" and str(action).lower() in {"authentication", "login", "logon", "ssh"}:
        message = "login failed"
    return " ".join(f"{key}={value}" for key, value in fields.items() if value) + f" {message}"


def _event_lines(text: str):
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            records = json.loads(stripped)
        except (ValueError, RecursionError):
            pass
        else:
            if isinstance(records, list):
                yield from (_normalize_record(record) for record in records if isinstance(record, dict))
                return
            if isinstance(records, dict):
                yield _normalize_record(records)
                return
    fields = None
    lines = iter(text.splitlines())
    first = next(lines, "")
    if "," in first and set(first.lower().split(",")) & {"src_ip", "source.ip", "id.orig_h", "dest_ip", "dst_ip"}:
        try:
            for record in csv.DictReader(chain([first], lines)):
                yield _normalize_record(record)
        except csv.Error:
            return
        return
    for line in chain([first], lines):
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif line.startswith("#"):
            continue
        elif fields is not None:
            yield _normalize_record(dict(zip(fields, line.split("\t"))))
        elif line.lstrip().startswith("{"):
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                yield line
            else:
                yield _normalize_record(record) if isinstance(record, dict) else line
        else:
            yield line


def analyze_network_logs(text: str, *, aegisdoc: AegisDoc | None = None) -> NetworkAnalysis:
    """Analiza syslog o eventos de texto/JSON por línea sin conservar los registros brutos."""
    doc = aegisdoc if aegisdoc is not None else AegisDoc()
    external_ips: set[str] = set()
    suspicious_domains: set[str] = set()
    failed_auth: Counter[str] = Counter()
    large_transfers = 0
    scans = 0
    destination_ports = defaultdict(set)
    for line in _event_lines(text):
        addresses = [
            address for match in _ADDRESS.finditer(line)
            if (address := _address(match.group())) is not None
        ]
        external_ips.update(str(address) for address in addresses if _public(address))
        if _AUTH_FAILURE.search(line):
            source = _SRC.search(line)
            actor = _address(source[1]) if source else (addresses[0] if addresses else None)
            if actor is not None:
                failed_auth[str(actor)] += 1
        destination = _DST.search(line)
        source = _SRC.search(line)
        if line.startswith("event=port_scan "):
            scans += 1
        elif not line.startswith("event=flow ") and source and destination and (port := _DST_PORT.search(line)):
            src, dst = _address(source[1]), _address(destination[1])
            if src is not None and dst is not None and 0 < int(port[1]) <= 65535:
                destination_ports[src, dst].add(int(port[1]))
        byte_count = _BYTES_OUT.search(line)
        if destination and byte_count and int(byte_count[1]) >= EGRESS_BYTES_THRESHOLD:
            address = _address(destination[1])
            if address is not None and _public(address):
                large_transfers += 1
        domain_field = _DOMAIN_FIELD.search(line)
        if domain_field:
            domain = normalize_domain(domain_field[1])
            if domain and (_SUSPICIOUS.search(line) or is_suspicious_domain(domain)):
                suspicious_domains.add(domain)

    evidence = (
        (_BRUTE_FORCE, sum(count >= AUTH_FAILURE_THRESHOLD for count in failed_auth.values()), "Fuentes agregadas"),
        (_EXFILTRATION, large_transfers, "Eventos sobre el umbral de egreso"),
        (_SUSPICIOUS_DOMAINS, len(suspicious_domains), "Dominios marcados"),
        (_PORT_SCAN, scans + sum(len(ports) >= PORT_SCAN_THRESHOLD for ports in destination_ports.values()),
         "Pares de direcciones con múltiples puertos"),
    )
    findings = [
        rule.finding(agent="blue_team", category="blue_team", evidence=f"{label}: {count}.", aegisdoc=doc)
        for rule, count, label in evidence if count
    ]
    return NetworkAnalysis(
        external_ips=tuple(
            doc.sanitize(value, sensitivity="forensic").sanitized_context for value in sorted(external_ips)
        ),
        suspicious_domains=tuple(
            doc.sanitize(value, sensitivity="forensic").sanitized_context for value in sorted(suspicious_domains)
        ),
        findings=findings,
    )
