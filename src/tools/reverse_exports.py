"""Inventario e importación pasiva de exportaciones de Ghidra e IDA."""

import json
import os
import re
import shutil
from pathlib import Path

from src.tools.pcap_ingestor import ForensicInputError

MAX_REVERSE_EXPORT_BYTES = 2 * 1024 * 1024
REVERSE_TOOLS = ("Ghidra", "IDA")
_ADDRESS = re.compile(r"(?:0x)?[0-9a-fA-F]{1,16}\Z")


def installed_reverse_tools() -> dict[str, bool]:
    home = os.environ.get("DFIR_GHIDRA_HOME")
    ida = os.environ.get("DFIR_IDA_PATH")
    names = ("analyzeHeadless", "analyzeHeadless.bat", "analyzeHeadless.sh")
    return {
        "Ghidra": bool(any(shutil.which(name) for name in names)
                       or (home and any((Path(home) / "support" / name).is_file() for name in names))),
        "IDA": bool((ida and Path(ida).is_file())
                    or any(shutil.which(name) for name in ("idat", "idat64", "ida", "ida64"))),
    }


def parse_reverse_export(data: bytes, tool: str, sample_sizes: dict[str, int]) -> tuple[str, list, list]:
    """Devuelve filas acotadas y exige la huella exacta del binario inspeccionado."""
    if tool not in REVERSE_TOOLS or not data or len(data) > MAX_REVERSE_EXPORT_BYTES:
        raise ForensicInputError("Exportación de ingeniería inversa vacía, incompatible o mayor de 2 MiB.")
    try:
        parsed = json.loads(data.decode("utf-8-sig"))
        digest = parsed.get("sha256") if isinstance(parsed, dict) else None
    except (UnicodeError, ValueError, RecursionError):
        raise ForensicInputError("La exportación de ingeniería inversa debe ser JSON válido.") from None
    if not isinstance(digest, str) or digest.lower() not in sample_sizes:
        raise ForensicInputError(f"La exportación de {tool} debe indicar el SHA-256 de la muestra o copia adjunta.")
    digest = digest.lower()
    observations, strings = [], []
    schema = {
        "imports": ("re_import", ("name",), "address"),
        "functions": ("re_function", ("name",), "address"),
        "xrefs": ("re_xref", (), "from"),
    }
    for key in (*schema, "strings"):
        rows = parsed.get(key, [])
        if not isinstance(rows, list) or len(rows) > 5000 or any(not isinstance(row, dict) for row in rows):
            raise ForensicInputError(f"Exportación de {tool}: se esperaban hasta 5000 objetos en {key}.")
        for row in rows:
            if key == "strings":
                offset, value = row.get("file_offset"), row.get("value")
                if type(offset) is int and 0 <= offset < sample_sizes[digest] and isinstance(value, str) and value.isascii():
                    strings.append((offset, value[:4096]))
                continue
            kind, fields, address_key = schema[key]
            address = row.get(address_key)
            if not isinstance(address, str) or not _ADDRESS.fullmatch(address):
                continue
            values = [row.get(field) for field in fields]
            if key == "xrefs":
                target = row.get("to")
                if isinstance(target, str) and _ADDRESS.fullmatch(target):
                    observations.append((kind, f"{address} → {target}", "Referencia cruzada"))
            elif all(isinstance(value, str) and value.strip() for value in values):
                module = row.get("module")
                prefix = f"{module[:100]}!" if key == "imports" and isinstance(module, str) and module else ""
                observations.append((kind, prefix + values[0][:180], f"Dirección {address}"))
    return digest, observations, strings
