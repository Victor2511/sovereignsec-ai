"""Contrato de evidencia redactada para un caso local de Blue Team."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import PureWindowsPath
import re
from typing import Literal

from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import Finding
from src.tools.pcap_ingestor import ForensicInputError, MAX_EVIDENCE_BYTES

Source = Literal["network", "memory", "sample"]
Certainty = Literal["observed", "inferred"]
MAX_CASE_BYTES = 12 * MAX_EVIDENCE_BYTES
MAX_CASE_FILES = 12


@dataclass(frozen=True)
class Observation:
    kind: str
    value: str
    reference: str
    certainty: Certainty = "observed"
    timestamp: str | None = None
    pid: str | None = None


@dataclass(frozen=True)
class CaseEvidence:
    source: Source
    name: str
    sha256: str
    size: int
    observations: tuple[Observation, ...]
    limitations: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()
    disk_backed: bool = False


def clean_text(doc: AegisDoc, text: str, *, preserve_network_addresses: bool = False) -> str:
    # Evita caracteres de control en la consola y conserva barras, casing y espacios internos.
    text = "".join(char if char.isprintable() else " " for char in text)
    return doc.sanitize(text, sensitivity="forensic", preserve_network_addresses=preserve_network_addresses).sanitized_context


class EvidenceBuilder:
    def __init__(self, source: Source, filename: str, data: bytes, aegisdoc: AegisDoc | None = None):
        if not data or len(data) > MAX_EVIDENCE_BYTES:
            raise ForensicInputError("El archivo de evidencia está vacío o supera 25 MiB.")
        self._doc = aegisdoc if aegisdoc is not None else AegisDoc()
        self._source = source
        self._name = clean_text(self._doc, PureWindowsPath(filename).name)[:256]
        self._size = len(data)
        self._hash = sha256(data).hexdigest()
        self._observations: dict[tuple[str, ...], Observation] = {}
        self.limitations: list[str] = []

    def add(
        self, kind: str, value: object, reference: str, *,
        certainty: Certainty = "observed", timestamp: str | None = None, pid: str | None = None,
    ) -> None:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return
        value = str(value)
        if not value.strip() or value.strip().lower() in {"-", "n/a", "unreadable", "not applicable"}:
            return
        if len(value) > 4096:
            return
        if kind == "mail_sender_address":
            # El From es evidencia local solicitada. Solo conservar una dirección simple y acotada.
            if not re.fullmatch(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+", value) or len(value) > 254:
                return
        else:
            value = clean_text(self._doc, value, preserve_network_addresses=True)
        per_transfer = kind in {"smb_ack", "smb_write", "smb_read", "http_exchange", "http_request_body", "smb_native",
                                "http_path", "http_host", "http_peer", "http_body_review", "http_pe_sha256",
                                "http_pe_timestamp", "http_lolbin", "http_drop_candidate"}
        derived = reference.partition(" · ")[0] if reference.startswith("Copia descomprimida SHA-256 ") else ""
        if reference.startswith("Miembro SHA-256 ") or kind.startswith("mail_"):
            derived = reference.rsplit(" · ", 1)[0] if kind.startswith("mail_") else reference.split(" · ", 1)[0]
        if kind in {"sample_member", "sample_member_sha256", "archive_entry"}:
            derived = reference
        key = (kind, value, pid or "", reference if per_transfer else derived)
        priority = kind in {"shell_banner", "reverse_port", "callback_port", "scan_source",
                            "http_user_agent", "http_tool", "unc_path", "smb_filename",
                            "smb_write", "smb_ack", "smb_read", "http_exchange", "http_body_review", "http_pe_sha256",
                            "http_pe_timestamp", "http_lolbin", "http_drop_candidate"}
        if len(self._observations) >= (10000 if priority else 9500) and key not in self._observations:
            note = "La fuente alcanzó el límite de inventario; se reservaron plazas para indicios prioritarios."
            if note not in self.limitations:
                self.limitations.append(note)
            return
        self._observations.setdefault(
            key, Observation(kind, value, clean_text(self._doc, reference, preserve_network_addresses=True),
                             certainty, timestamp, pid),
        )

    def finish(self, findings: tuple[Finding, ...] = ()) -> CaseEvidence:
        return CaseEvidence(
            self._source, self._name, self._hash, self._size, tuple(self._observations.values()),
            tuple(dict.fromkeys(self.limitations)), findings,
        )
