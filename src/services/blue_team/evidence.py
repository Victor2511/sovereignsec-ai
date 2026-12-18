"""Incorporación, límites, referencias y correlación de evidencias del caso."""

import re
import unicodedata
from pathlib import PureWindowsPath

from src.tools.dfir_evidence import CaseEvidence, MAX_CASE_BYTES, MAX_CASE_FILES
from src.tools.network_forensics import normalize_domain
from src.tools.pcap_ingestor import ForensicInputError


_LABELS = {"network": "Red", "memory": "Memoria", "sample": "Muestra"}


_KINDS = {
    "http_headers": {"http_user_agent", "http_server"},
    "file_name": {"http_filename", "smb_filename"},
    "disk_path": {"disk_path", "service_path"},
    "ports": {"destination_port", "remote_port", "local_port"},
    "processes": {"process", "network_process", "pid"},
    "domains": {"domain", "tls_sni", "http_host"},
    "ips": {"source_ip", "destination_ip", "remote_ip", "sample_ip"},
}


_PRIVATE = re.compile(r"\[REDACTED_[A-Z_]+\]")


_BASELINE_DOMAINS = (
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
    "msftconnecttest.com", "msftncsi.com", "crl.microsoft.com", "c.pki.goog",
)


def add_case_evidence(case: tuple[CaseEvidence, ...], incoming: CaseEvidence) -> tuple[CaseEvidence, ...]:
    for index, item in enumerate(case):
        same_source = (item.sha256, item.source) == (incoming.sha256, incoming.source)
        same_plugin = item.limitations[:1] == incoming.limitations[:1] or incoming.source != "memory"
        if same_source and same_plugin:
            return (*case[:index], incoming, *case[index + 1:])
    buffered = sum(item.size for item in (*case, incoming) if not item.disk_backed)
    if len(case) >= MAX_CASE_FILES or buffered > MAX_CASE_BYTES:
        raise ForensicInputError("El caso alcanzó su límite de 12 archivos o 300 MiB de evidencia original.")
    return (*case, incoming)


def _fold(value: str) -> str:
    return "".join(char for char in unicodedata.normalize("NFKD", value.casefold()) if not unicodedata.combining(char))


def _reference(item, observation) -> str:
    return f"{_LABELS[item.source]} · {item.name} · SHA-256 {item.sha256[:12]}… · {observation.reference}"


def _all(case):
    return [(item, observation) for item in case for observation in item.observations]


def _overlaps(case):
    links = {}
    for item, observation in _all(case):
        if _PRIVATE.search(observation.value):
            continue
        if observation.kind in _KINDS["domains"]:
            value, group = _report_domain(observation.value), "dominio"
        elif observation.kind in _KINDS["ips"]:
            value, group = observation.value, "IP"
        elif observation.kind in {"socket_peer", "callback_peer"}:
            value, group = observation.value, "socket"
        else:
            continue
        if value:
            links.setdefault((group, value), {}).setdefault(item.source, (item, observation))
    return [(group, value, sources) for (group, value), sources in links.items() if len(sources) > 1]


def _known_sources(question: str) -> set[str]:
    patterns = {"network": r"\b(?:pcapng?|captura)\b",
                "memory": r"\b(?:memoria|volcado|memdump|volatility|netscan|pslist|pstree|cmdline|filescan|svcscan)\b|\.v?mem\b",
                "sample": r"\b(?:muestra|binario|sample)\b"}
    return {source for source, pattern in patterns.items() if re.search(pattern, question)}


def _key_evidence(case):
    priorities = ("reverse_port", "callback_port", "shell_banner", "smb_ack", "smb_write", "scan_source", "http_tool",
                  "unc_path", "smb_filename", "http_filename", "kernel_base", "service_path",
                  "yara_match", "malware_family", "packer", "file_type")
    observed = _all(case)
    return [(item, fact) for kind in priorities for item, fact in observed if fact.kind == kind]


def _packing_notes(case) -> list[str]:
    rows = [(item, fact) for item, fact in _all(case) if item.source == "sample"]
    notes = list(dict.fromkeys(fact.value for _, fact in rows if fact.kind == "packing_scope"))
    notes.extend(f"Copia descomprimida SHA-256 {fact.value} · {fact.reference}."
                 for _, fact in rows if fact.kind == "unpacked_sha256")
    return list(dict.fromkeys(notes))


def _basename(value: str) -> str:
    return PureWindowsPath(value).name.casefold()


def _baseline(domain: str) -> bool:
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in _BASELINE_DOMAINS)


def _report_domain(value: str) -> str | None:
    domain = normalize_domain(value.strip())
    return domain if domain and "." in domain and not domain.rsplit(".", 1)[-1].isdecimal() else None


def _http_stream_reference(item, fact):
    frame = re.search(r"trama final (\d+), HTTP", fact.reference)
    if not frame:
        return _reference(item, fact)
    for native in item.observations:
        if native.kind == "http_header_exchange" and (match := re.match(
            rf"TShark trama {frame[1]}, (tcp\.stream == \d+)\b", native.reference,
        )):
            return f"{_reference(item, fact)} · {match[1]} (TShark)"
    return _reference(item, fact)
