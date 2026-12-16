"""Cross-reference analyst-supplied public indicators without sending samples."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from src.tools.network_forensics import normalize_domain
from src.tools.pcap_ingestor import ForensicInputError

_CATALOG = Path(__file__).with_name("sample_intelligence_catalog.json")
_HASH_KINDS = {"sha256", "sha1", "sample_member_sha256", "sample_embedded_sha256", "sample_embedded_sha1", "unpacked_sha256"}


def enrich_sample_intelligence(evidence, sample_bytes, document=None):
    if _CATALOG.is_file():
        correlate_sample_intelligence(evidence, _CATALOG.read_bytes(), sample_bytes)
    if document is not None:
        correlate_sample_intelligence(evidence, document, sample_bytes)


def sample_hash_inventory(case):
    return [
        {"hash": fact.value, "algorithm": "sha256" if len(fact.value) == 64 else "sha1",
         "file": item.name, "reference": fact.reference}
        for item in case if item.source == "sample"
        for fact in item.observations if fact.kind in _HASH_KINDS
    ]


def correlate_sample_intelligence(evidence, document: bytes, sample_bytes):
    if len(document) > 256 * 1024:
        raise ForensicInputError("El JSON de inteligencia supera 256 KiB.")
    try:
        records = json.loads(document)
    except (ValueError, RecursionError):
        raise ForensicInputError("El archivo de inteligencia debe ser JSON válido.") from None
    if not isinstance(records, list) or len(records) > 256:
        raise ForensicInputError("La inteligencia debe contener una lista de hasta 256 indicadores.")
    facts = evidence.finish().observations
    hashes = {fact.value: fact.reference for fact in facts if fact.kind in _HASH_KINDS}
    for record in records:
        if not isinstance(record, dict):
            continue
        digest, source = record.get("hash"), record.get("source")
        if not isinstance(digest, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", digest.lower()):
            continue
        digest = digest.lower()
        if digest not in hashes or not isinstance(source, str) or len(source) > 512:
            continue
        try:
            url = urlsplit(source)
            if url.scheme != "https" or not url.hostname or url.username or any(ch.isspace() for ch in source):
                continue
        except ValueError:
            continue
        reference = f"{hashes[digest]} · coincidencia exacta {digest} · fuente externa declarada {source}"
        domains = record.get("c2_domains")
        if isinstance(domains, list):
            for value in domains[:16]:
                if isinstance(value, str) and (domain := normalize_domain(value)):
                    evidence.add("sample_c2_intel", domain, reference, certainty="inferred")
        for field, kind in (("family", "malware_family"), ("actor", "sample_actor"),
                            ("first_written", "sample_first_written"), ("driver", "sample_driver_intel")):
            value = record.get(field)
            if isinstance(value, str) and len(value) <= 120:
                evidence.add(kind, value, reference, certainty="inferred")
        account = record.get("account")
        if digest not in sample_bytes or not isinstance(account, str) or not re.fullmatch(r"[A-Za-z][\w .-]{2,63}", account, re.ASCII):
            continue
        data = sample_bytes[digest]
        for encoding, terminator in (("ascii", b"\0"), ("utf-16-le", b"\0\0")):
            token = account.encode(encoding)
            pattern = re.compile(rb"(?<![A-Za-z0-9_.-])" + re.escape(token + terminator))
            if match := pattern.search(data):
                evidence.add("sample_account", account,
                             f"{reference} · literal {encoding} cotejado en offset {match.start():#x}",
                             certainty="inferred")
