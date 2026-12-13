"""Inspección estática de muestras en memoria y evaluación YARA local."""

import hashlib
import re
import subprocess
import zlib
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import PureWindowsPath
from urllib.parse import urlsplit

try:
    import pefile
except ImportError:
    pefile = None
try:
    import yara
except ImportError:
    yara = None

from src.privacy.aegisdoc import AegisDoc
from src.tools.dfir_evidence import CaseEvidence, EvidenceBuilder
from src.tools.dfir_native import KALI_BACKEND, LOCAL_BACKEND, native_strings, yara_wsl
from src.tools.pcap_ingestor import ForensicInputError, MAX_EVIDENCE_BYTES
from src.tools.elf_forensics import inspect_elf
from src.tools.reverse_exports import parse_reverse_export
from src.tools.sample_containers import inspect_sample_container
from src.tools.sample_intelligence import enrich_sample_intelligence
from src.tools.upx_isolation import unpack_upx

_STRINGS = re.compile(rb"[\x20-\x7e]{5,4096}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){5,4096}")
_DOMAIN = re.compile(r"(?<![\w@.-])(?:[a-z0-9-]{1,63}\.)+(?:com|org|net|io|ru|biz|xyz|top|onion|info|test)(?![\w.-])", re.I)
_IP = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
_PATH = re.compile(
    r"""(?:[a-zA-Z]:\\|\\\\)[^"\r\n<>|]{3,260}\.(?:exe|dll|ps1|bat|cmd|sys|aspx|php|"""
    r"""js|vbs|msi|scr|dat|log|txt|ini|cfg|json|xml|tmp|zip)(?![\w.])""", re.I,
)
_MUTEX = re.compile(r"\b(?:Global|Local)\\[a-zA-Z0-9_.-]{3,100}")
_URL = re.compile(r"""https?://[^\s<>"']{1,500}""", re.I)
_TOOLS = re.compile(r"\b(?:powershell|cmd|wscript|cscript|rundll32|regsvr32|mshta|certutil|bitsadmin|msiexec|installutil|msbuild)\.exe\b", re.I)
_REGISTRY = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS|HKLM|HKCU|HKU)\\(?:[a-z0-9_ .{}-]{1,70}\\)*[a-z0-9_ .{}-]{1,70}",
    re.I,
)
_COMMAND_FLAGS = re.compile(r"(?i)\b(?:powershell|cmd|wscript|cscript|rundll32|regsvr32|mshta)\.exe[ \t]+(-[a-z]{1,24}|/[a-z]{1,12})(?=\s|$)")
_RUNTIME_MARKER = re.compile(
    r"(?<![\w.])(?:AUTOIT\.ERROR|AUTOITWINGETTITLE|AU3!EA0[56]|PyInstaller|"
    r"UPX[012]|MPRESS[12])(?![\w.])", re.I,
)
_FILE_LITERAL = re.compile(r"(?<![\w.])[\w-]{2,80}\.(?:exe|sys|dat|ps1|bat|vbs)\b", re.I)
_TASK_CREATE = re.compile(r'\bschtasks(?:\.exe)?\s+/create\b[^\r\n]{0,500}?\s/tn\s+(?:"([^"]{1,120})"|([\w.%\\-]{1,120}))', re.I)
_CONSOLE_WARNING = re.compile(r"\b(?:disable|turn off|desactiva\w*)\b[^\r\n]{0,110}\b(?:antivirus|anti[_ -]?virus|anti[_ -]?malware)\b(?:\s+(?:software|protection|programs?))?", re.I)
_ACCOUNT_LABEL = re.compile(r"""\b(?:username|user_name|login)\s*[:=]\s*["']?([a-z][a-z0-9_.-]{2,63})\b""", re.I)
MAX_YARA_BYTES = 128 * 1024


def _inspect_pe_payloads(data, evidence, origin, inspect_child):
    """Read bounded PE overlays/resources and isolate the certificate table from strings."""
    if pefile is None or not data.startswith(b"MZ"):
        return data
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return data
    try:
        certificate = None
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) > 4:
            offset, size = directories[4].VirtualAddress, directories[4].Size
            if offset and size >= 8 and offset + size <= len(data):
                certificate = (offset, offset + size)
                evidence.add("pe_certificate_table", f"{size} bytes", f"{origin} · PE offset {offset:#x} · firma sin validar")
        regions = []
        if (offset := pe.get_overlay_data_start_offset()) is not None:
            end = certificate[0] if certificate and certificate[0] >= offset else len(data)
            if end > offset:
                regions.append(("overlay PE", offset, end - offset))
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for resource in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", ())[:32]:
            for entry in getattr(getattr(resource, "directory", None), "entries", ())[:32]:
                for leaf in getattr(getattr(entry, "directory", None), "entries", ())[:8]:
                    if hasattr(leaf, "data") and len(regions) < 128:
                        info = leaf.data.struct
                        try:
                            offset = pe.get_offset_from_rva(info.OffsetToData)
                        except pefile.PEFormatError:
                            continue
                        regions.append((f"recurso PE {resource.id}/{entry.id}/{leaf.id}", offset, info.Size))
        decode_budget = MAX_EVIDENCE_BYTES
        for label, offset, size in regions:
            if size < 64 or offset < 0 or offset + size > len(data):
                continue
            if certificate and offset < certificate[1] and offset + size > certificate[0]:
                continue
            region = data[offset:offset + size]
            reference = f"{origin} · {label} en offset {offset:#x}"
            if region.startswith(b"MZ"):
                inspect_child(region, reference)
            for start in (0, 4):
                if decode_budget <= 0:
                    evidence.limitations.append("Se agotó el presupuesto de descompresión de regiones PE.")
                    break
                header = region[start:start + 2]
                if header[0] & 15 != 8 or int.from_bytes(header, "big") % 31:
                    continue
                try:
                    inflater = zlib.decompressobj()
                    decoded = inflater.decompress(region[start:], decode_budget + 1)
                except zlib.error:
                    continue
                decode_budget -= len(decoded)
                if not inflater.eof or inflater.unused_data or decode_budget < 0:
                    continue
                inspect_child(decoded, f"{reference} · zlib en offset {offset + start:#x}")
        if certificate:
            start, end = certificate
            return data[:start] + bytes(end - start) + data[end:]
        return data
    finally:
        pe.close()


def _inspect_pe(data: bytes, evidence: EvidenceBuilder, origin: str = "Muestra original") -> bool:
    if pefile is None:
        evidence.limitations.append("pefile no está instalado. Se conservan hashes y cadenas filtradas.")
        return False
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        evidence.limitations.append("La muestra no pudo interpretarse como PE; se calcularon hashes y cadenas filtradas.")
        return False
    try:
        def add(kind, value, ref, **kwargs):
            evidence.add(kind, value, f"{origin} · pefile · {LOCAL_BACKEND} · {ref}", **kwargs)

        add("file_type", "PE", "cabecera DOS/PE")
        add("pe_machine", hex(pe.FILE_HEADER.Machine), "PE FileHeader")
        if pe.FILE_HEADER.Characteristics & 0x2000:
            add("pe_role", "DLL", "PE FileHeader.Characteristics")
        elif pe.OPTIONAL_HEADER.Subsystem == 1:
            add("pe_role", "Ejecutable de subsistema nativo", "PE OptionalHeader.Subsystem")
        stamp = pe.FILE_HEADER.TimeDateStamp
        if stamp not in {0, 0xFFFFFFFF}:
            add("pe_timestamp", datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat(), "PE FileHeader.TimeDateStamp")
        add("pe_image_base", hex(pe.OPTIONAL_HEADER.ImageBase), "PE OptionalHeader")
        add("pe_entry_point", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "PE OptionalHeader, RVA")
        entry = pe.get_section_by_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        if entry is not None:
            add("pe_entry_section", entry.Name.rstrip(b"\0").decode("ascii", "replace"), "PE sección del entry point")
        marker = data.find(b"UPX!", 0, min(len(data), 65536))
        if marker >= 0:
            add("packer_marker", "UPX!", f"firma literal en offset {marker:#x}")
        upx_sections = []
        dense = []
        for index, section in enumerate(pe.sections[:96], 1):
            name = section.Name.rstrip(b"\0").decode("ascii", "replace")
            ref = f"PE sección {index}, offset {section.PointerToRawData:#x}"
            entropy = section.get_entropy()
            add("pe_section", f"{name}, entropía {entropy:.3f}, RVA {section.VirtualAddress:#x}", ref)
            if section.SizeOfRawData >= 512 and entropy >= 7.2:
                dense.append(name)
                add("packing_entropy", f"{name}: {entropy:.3f} bits/byte", ref)
            if name in {"UPX0", "UPX1", "UPX2"}:
                upx_sections.append(name)
                add("packer", "UPX", ref, certainty="inferred")
            if name in {"MPRESS1", "MPRESS2", ".MPRESS1", ".MPRESS2"}:
                add("packer", "MPRESS", ref, certainty="inferred")
        if marker >= 0 and not upx_sections:
            add("packer", "UPX", f"firma literal en offset {marker:#x}; sin secciones UPX reconocibles",
                         certainty="inferred")
        if upx_sections:
            add("packing_scope",
                         "El punto de entrada y las importaciones del PE empaquetado pueden corresponder al stub. "
                         "Las cadenas visibles pertenecen a los bytes almacenados; la compresión puede ocultar las del programa interno.",
                         "Estructura PE y secciones UPX")
        elif dense:
            add("packing_scope", "La entropía alta es compatible con compresión o cifrado. Por sí sola no identifica un empaquetador.",
                         "Entropía de secciones PE", certainty="inferred")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imported = set()
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:100]:
            dll = library.dll.decode("ascii", errors="replace")
            add("pe_import", dll, "PE tabla de importaciones")
            for symbol in library.imports[:256]:
                name = symbol.name.decode("ascii", errors="replace") if symbol.name else f"ordinal {symbol.ordinal}"
                add("pe_import", f"{dll}!{name}", "PE tabla de importaciones")
                imported.add(name)
        for description, names in (
            ("Asignación y cambio de protección de memoria", {"VirtualAlloc", "VirtualProtect"}),
            ("Resolución dinámica de funciones", {"LoadLibraryA", "GetProcAddress"}),
            ("Creación de procesos", {"CreateProcessA", "CreateProcessW", "ShellExecuteW"}),
            ("Acceso HTTP desde WinHTTP", {"WinHttpOpen", "WinHttpConnect"}),
            ("Acceso a recursos de red de Windows", {"WNetUseConnectionW", "WNetAddConnection2W"}),
            ("Envío de solicitudes ICMP Echo", {"IcmpSendEcho", "IcmpSendEcho2"}),
            ("Manipulación de memoria de otro proceso", {"VirtualAllocEx", "WriteProcessMemory"}),
        ):
            found = imported & names
            if found:
                add("sample_capability", description, "Imports PE: " + ", ".join(sorted(found)),
                             certainty="inferred")
        return bool(upx_sections and marker >= 0)
    finally:
        pe.close()


def _filter_string(value: str, offset: int, encoding: str, evidence: EvidenceBuilder, origin: str, *, extractor_source: str) -> None:
    for kind, extractor in (("domain", _DOMAIN), ("sample_path", _PATH), ("mutex", _MUTEX),
                            ("sample_ip", _IP), ("tool_string", _TOOLS), ("sample_url", _URL),
                            ("registry_path", _REGISTRY), ("command_flag", _COMMAND_FLAGS),
                            ("runtime_marker", _RUNTIME_MARKER), ("sample_filename", _FILE_LITERAL),
                            ("sample_task", _TASK_CREATE), ("sample_console_string", _CONSOLE_WARNING),
                            ("sample_account", _ACCOUNT_LABEL)):
        for item in extractor.finditer(value):
            group = (1 if item[1] else 2) if kind == "sample_task" else int(kind == "sample_account")
            token = item[group]
            if kind == "sample_filename" and token.lower().endswith(".sys"):
                kind_for_fact = "sample_driver"
            else:
                kind_for_fact = kind
            if kind == "sample_ip":
                try:
                    ip_address(token)
                except ValueError:
                    continue
            if kind == "sample_url":
                try:
                    url = urlsplit(token)
                    if not url.hostname or url.username is not None:
                        continue
                    token = f"{url.scheme}://{url.netloc}{url.path}"
                except ValueError:
                    continue
            position = offset + item.start(group) * (2 if encoding == "utf-16-le" else 1)
            evidence.add(kind_for_fact, token.strip(),
                         f"{origin} · {extractor_source} · cadena {encoding} en offset {position:#x}")


def _inspect_strings(data: bytes, evidence: EvidenceBuilder, origin: str = "Muestra original", *, progress=None) -> None:
    try:
        extracted = native_strings(data, progress=progress)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        extracted = None
    native_ascii = False
    if extracted is not None:
        source = f"strings · {extracted.backend}"
        for line in extracted.lines[:15000]:
            if match := re.fullmatch(r"\s*([0-9a-fA-F]+)\s+(.{5,4096})", line):
                native_ascii = True
                _filter_string(match[2], int(match[1], 16), "ascii", evidence, origin, extractor_source=source)
        if native_ascii:
            evidence.limitations.append(f"Se usó {source} para extraer cadenas ASCII con offsets.")
    for pattern, encoding in ((_STRINGS, "ascii"), (_WIDE, "utf-16-le")):
        if encoding == "ascii" and native_ascii:
            continue
        for index, match in enumerate(pattern.finditer(data)):
            if index >= 15000:
                evidence.limitations.append("Se alcanzó el límite de cadenas examinadas por codificación.")
                break
            _filter_string(match[0].decode(encoding), match.start(), encoding, evidence, origin,
                           extractor_source=f"Extractor Python · {LOCAL_BACKEND}")


def _run_yara(data: bytes, rules_text: bytes, evidence: EvidenceBuilder, origin: str = "Muestra original", *, progress=None) -> None:
    if not rules_text or len(rules_text) > MAX_YARA_BYTES:
        raise ForensicInputError("Las reglas YARA están vacías o superan 128 KiB.")
    backend = KALI_BACKEND if yara is None else LOCAL_BACKEND
    if yara is None:
        try:
            matches = yara_wsl(data, rules_text, progress=progress)
        except ValueError:
            raise ForensicInputError("No se pudieron evaluar las reglas YARA en Kali.") from None
        if matches is None:
            evidence.limitations.append("YARA no está disponible. Las reglas adjuntas quedaron sin evaluar.")
            return
    else:
        try:
            rules = yara.compile(source=rules_text.decode("utf-8-sig"), includes=False)
            matches = [(match.rule, match.meta.get("family")) for match in rules.match(data=data, timeout=5)]
        except yara.TimeoutError:
            evidence.limitations.append("YARA agotó su límite de 5 segundos sin un resultado concluido.")
            return
        except (UnicodeError, yara.Error):
            raise ForensicInputError("No se pudieron evaluar las reglas YARA locales.") from None
    evidence.add("yara_scan", len(matches), f"{origin} · YARA (yara-python) · {backend} · coincidencias registradas")
    for name, family in matches:
        reference = f"{origin} · YARA (yara-python) · {backend} · regla {name}"
        evidence.add("yara_match", name, reference)
        if family:
            evidence.add("malware_family", family, reference, certainty="inferred")


def analyze_sample(
    data: bytes, filename: str, *, rules_text: bytes | None = None, aegisdoc: AegisDoc | None = None,
    unpacked_data: bytes | None = None, unpacked_filename: str | None = None,
    reverse_exports: dict[str, bytes] | None = None,
    native_upx: bool = False, zip_password: str | None = None,
    intelligence: bytes | None = None, progress=None,
) -> CaseEvidence:
    evidence = EvidenceBuilder("sample", filename, data, aegisdoc)
    for algorithm in ("md5", "sha1", "sha256"):
        evidence.add(algorithm, hashlib.new(algorithm, data, usedforsecurity=False).hexdigest(), "archivo completo")
    derived_bytes = 0
    derived_hashes = set()
    intel_bytes = {}

    def inspect(blob, origin, depth=0):
        intel_bytes[hashlib.sha256(blob).hexdigest()] = blob
        intel_bytes[hashlib.sha1(blob, usedforsecurity=False).hexdigest()] = blob

        def inspect_child(child, reference):
            nonlocal derived_bytes
            if depth >= 3 or len(derived_hashes) >= 24 or derived_bytes + len(child) > MAX_EVIDENCE_BYTES:
                evidence.limitations.append("Se alcanzó el límite del análisis de cargas PE derivadas.")
                return
            if child.startswith(b"MZ"):
                pe_offset = int.from_bytes(child[60:64], "little")
                if pe_offset < 64 or child[pe_offset:pe_offset + 4] != b"PE\0\0":
                    return
            digest = hashlib.sha256(child).hexdigest()
            child_origin = f"Miembro SHA-256 {digest} · {reference} · {len(child)} bytes recuperados"
            evidence.add("sample_embedded_sha256", digest, child_origin)
            evidence.add("sample_embedded_sha1", hashlib.sha1(child, usedforsecurity=False).hexdigest(), child_origin)
            if digest in derived_hashes:
                return
            derived_hashes.add(digest)
            derived_bytes += len(child)
            inspect(child, child_origin, depth + 1)

        if blob.startswith(b"\x7fELF"):
            inspect_elf(blob, evidence, origin)
        upx = _inspect_pe(blob, evidence, origin) if blob.startswith(b"MZ") else False
        strings_data = _inspect_pe_payloads(blob, evidence, origin, inspect_child)
        _inspect_strings(strings_data, evidence, origin, progress=progress)
        if rules_text is not None:
            _run_yara(blob, rules_text, evidence, origin, progress=progress)
        return upx

    container = inspect_sample_container(
        data, filename, evidence, zip_password=zip_password.encode() if zip_password else None,
        inspect_member=inspect,
    )
    upx = not container and inspect(data, "Muestra original")
    if not container and not data.startswith((b"MZ", b"\x7fELF")):
        evidence.limitations.append("La muestra no tiene cabecera PE; se calcularon hashes y cadenas filtradas.")
    if rules_text is None:
        evidence.limitations.append("No se aportaron reglas YARA locales para atribución o clasificación.")
    original_digest = hashlib.sha256(data).hexdigest()
    sample_sizes = {original_digest: len(data)}
    provenance = "Copia aportada por el analista; relación declarada"
    if unpacked_data is not None:
        if not unpacked_data or len(unpacked_data) > MAX_EVIDENCE_BYTES or unpacked_data == data:
            raise ForensicInputError("La copia aportada debe ser distinta de la muestra y tener entre 1 byte y 25 MiB.")
    elif upx and native_upx:
        unpacked_data, provenance = unpack_upx(data, **({"progress": progress} if progress else {}))
        if unpacked_data is None:
            evidence.limitations.append(provenance)
    if unpacked_data and unpacked_data != data:
        digest = hashlib.sha256(unpacked_data).hexdigest()
        origin = f"Copia descomprimida SHA-256 {digest}"
        sample_sizes[digest] = len(unpacked_data)
        evidence.add("unpacked_sha256", digest, provenance)
        if unpacked_filename:
            evidence.add("unpacked_name", PureWindowsPath(unpacked_filename).name, f"{origin} · nombre aportado")
        if unpacked_data.startswith(b"\x7fELF"):
            inspect_elf(unpacked_data, evidence, origin)
        if unpacked_data.startswith(b"MZ"):
            _inspect_pe(unpacked_data, evidence, origin)
        _inspect_strings(unpacked_data, evidence, origin, progress=progress)
        if rules_text is not None:
            _run_yara(unpacked_data, rules_text, evidence, origin, progress=progress)
    for tool, export in (reverse_exports or {}).items():
        digest, observations, strings = parse_reverse_export(export, tool, sample_sizes)
        scope = "Muestra original" if digest == original_digest else f"Copia descomprimida SHA-256 {digest}"
        origin = f"{scope} · exportación {tool} para SHA-256 {digest}"
        evidence.add("reverse_export", tool, origin)
        for kind, value, reference in observations:
            evidence.add(kind, value, f"{origin} · {reference}")
        # Validar el offset y la codificación contra el archivo al que se refiere.
        binary = data if digest == original_digest else unpacked_data
        for offset, value in strings:
            for encoding in ("ascii", "utf-16-le"):
                if binary.startswith(value.encode(encoding), offset):
                    _filter_string(value, offset, encoding, evidence, origin,
                                   extractor_source=f"Exportación {tool} cotejada con el archivo · {LOCAL_BACKEND}")
                    break
    evidence.limitations.append("Las cadenas e importaciones describen artefactos y capacidades potenciales, no su ejecución.")
    enrich_sample_intelligence(evidence, intel_bytes, intelligence)
    return evidence.finish()
