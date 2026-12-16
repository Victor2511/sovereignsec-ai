"""Adaptador de exportaciones JSON de Volatility 3, sin abrir un dump como ejecutable."""

import csv
import json
import mmap
import os
import re
import hashlib
import subprocess
import tempfile
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from ipaddress import ip_address
from itertools import chain
from pathlib import PureWindowsPath
from pathlib import Path

from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import PROJECT_ROOT
from src.tools.dfir_evidence import CaseEvidence, EvidenceBuilder, Observation, clean_text
from src.tools.dfir_native import _kali, backend_path, bounded_command, forensic_tool, is_kali_command
from src.tools.pcap_ingestor import ForensicInputError, MAX_EVIDENCE_BYTES

MEMORY_PLUGINS = ("info", "pslist", "pstree", "cmdline", "netscan", "dlllist", "malfind", "svcscan", "modules", "filescan")
MEMORY_PLUGINS += ("process_review",)
DEFAULT_DUMP_PLUGINS = ("info", "pstree", "netscan", "svcscan", "pslist", "cmdline", "filescan", "process_review")
REVIEW_LABELS = {
    "memory_profile": "Perfil compatible de Volatility 2", "kdbg": "KDBG virtual",
    "hidden_process": "Proceso candidato a ocultación (ausente de pslist)",
    "physical_process": "Offset físico de EPROCESS", "hidden_path": "Ruta del PEB",
    "forward_process": "Destino de ActiveProcessLinks.Flink", "pool_tag": "PoolTag ASCII",
    "pool_address": "Dirección física de PoolTag", "private_pe": "VAD privado ejecutable con PE",
    "memory_family": "Familia candidata",
}
INITIAL_DUMP_PLUGINS = ("info",)
_EXPORT_GUIDANCE = "También puedes aportar una exportación JSON/TSV del plugin."
_SYMBOLS_GUIDANCE = "Configura DFIR_SYMBOLS_DIR o --memory-symbols con los símbolos de esa compilación de Windows."
_FIELDS = {
    "pslist": {"process": ("ImageFileName", "Process"), "ppid": ("PPID",)},
    "pstree": {"process": ("ImageFileName", "Process"), "ppid": ("PPID",),
               "disk_path": ("Path", "ImagePath")},
    "cmdline": {"process": ("Process", "ImageFileName"), "command_line": ("Args", "CommandLine")},
    "netscan": {"network_process": ("Owner", "Process"), "remote_ip": ("ForeignAddr", "RemoteAddr"),
                "remote_port": ("ForeignPort", "RemotePort"), "local_port": ("LocalPort",),
                "socket_state": ("State",)},
    "dlllist": {"module_path": ("Path",), "module_name": ("Name",)},
    "malfind": {"memory_region": ("Start VPN", "Start", "Address"), "memory_protection": ("Protection",)},
    "svcscan": {"service": ("Name", "ServiceName"), "service_path": ("Binary", "BinaryPath"),
                "service_start": ("Start",)},
    "modules": {"module_path": ("Path",), "module_name": ("Name",), "module_base": ("Base",)},
    "filescan": {"disk_path": ("Name", "FileName", "Path"), "file_offset": ("Offset",)},
}
_SECRET_SWITCH = re.compile(
    r"""(?i)(?<!\w)(?:-{1,2}|/)(?:password|passwd|token|secret|api[-_]?key)\s+(?:"[^"]*"|'[^']*'|\S+)"""
)


def _utc(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        pass
    return None


def _rows(data: bytes):
    try:
        text = data.decode("utf-8-sig")
    except (ValueError, RecursionError):
        raise ForensicInputError("La exportación de Volatility debe estar en UTF-8.") from None
    if not text.lstrip().startswith(("[", "{")):
        lines = text.splitlines()
        for index, line in enumerate(lines):
            if "\t" not in line or not {"variable", "pid", "offset", "name"} & set(line.lower().split("\t")):
                continue
            try:
                for row in csv.DictReader(lines[index:], delimiter="\t"):
                    yield {key: value.lstrip("* ") if key == "PID" and value else value for key, value in row.items()}
            except csv.Error:
                raise ForensicInputError("La tabla TSV de Volatility contiene una fila inválida.") from None
            return
        raise ForensicInputError("No se encontró una tabla TSV de Volatility ni JSON válido.")
    try:
        content = json.loads(text)
    except (ValueError, RecursionError):
        raise ForensicInputError("La exportación de Volatility debe ser JSON válido.") from None
    if isinstance(content, dict):
        content = content.get("rows", [content])
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        raise ForensicInputError("La exportación de Volatility no contiene filas.")
    stack = [iter(content)]
    end = object()
    while stack:
        row = next(stack[-1], end)
        if row is end:
            stack.pop()
        elif isinstance(row, dict):
            yield row
            children = row.get("__children")
            if isinstance(children, list) and children:
                stack.append(iter(children))


def _export_plugin(filename: str, row: dict) -> str:
    columns = {str(key).lower() for key in row}
    if {"kind", "value", "pid"} <= columns:
        return "process_review"
    markers = (
        ({"kernel base", "variable"}, "info"),
        ({"foreignaddr", "remoteaddr", "foreignport", "remoteport"}, "netscan"),
        ({"args", "commandline"}, "cmdline"),
        ({"start vpn", "protection"}, "malfind"),
        ({"binary", "binarypath", "servicename"}, "svcscan"),
        ({"__children"}, "pstree"),
    )
    for keys, plugin in markers:
        if columns & keys:
            return plugin
    named = next((plugin for plugin in MEMORY_PLUGINS
                  if re.search(rf"(?<![a-z0-9]){plugin}(?![a-z0-9])", filename, re.I)), None)
    if named:
        return named
    if "ppid" in columns:
        return "pstree" if columns & {"path", "imagepath"} else "pslist"
    if "base" in columns and "name" in columns:
        return "dlllist" if "pid" in columns else "modules"
    if any(key.startswith("offset") for key in columns) and columns & {"name", "filename", "path"}:
        return "filescan"
    raise ForensicInputError(
        "No se pudo identificar el plugin de la exportación. Incluye su nombre en el archivo, por ejemplo windows.netscan.tsv."
    )


def parse_volatility(
    data: bytes, filename: str, plugin: str | None = None, *, aegisdoc: AegisDoc | None = None,
) -> CaseEvidence:
    evidence = EvidenceBuilder("memory", filename, data, aegisdoc)
    rows = _rows(data)
    if plugin is None:
        first = next(rows, None)
        if first is None:
            raise ForensicInputError("La exportación de Volatility no contiene filas.")
        plugin = _export_plugin(PureWindowsPath(filename).name, first)
        rows = chain((first,), rows)
    if plugin not in MEMORY_PLUGINS:
        raise ForensicInputError("Plugin de Volatility no compatible.")
    evidence.limitations.append(f"Fuente de memoria: exportación de Volatility 3 windows.{plugin}.")
    info = {}
    for number, row in enumerate(rows, 1):
        if number > 5000:
            evidence.limitations.append("Se examinaron las primeras 5000 filas de la exportación.")
            break
        ref = f"windows.{plugin}, fila {number}"
        if plugin == "process_review":
            ref = f"process_review.ProcessReview, fila {number}"
        pid = row.get("PID")
        pid = str(pid) if isinstance(pid, (int, str)) and re.fullmatch(r"[0-9]{1,10}", str(pid)) else None
        if pid is not None:
            ref += f", PID {pid}"
        timestamp = _utc(row.get("CreateTime") or row.get("Created"))
        if plugin == "info":
            label = str(row.get("Variable", "")).strip().lower()
            info[label] = str(row.get("Value", "")), number
            if label in {"kddebuggerdatablock", "kdbg"}:
                try:
                    address = int(str(row.get("Value")), 0)
                    if address > 0:
                        evidence.add("kdbg", hex(address), ref + " · KdDebuggerDataBlock")
                except ValueError:
                    pass
            kernel = row.get("Value") if label == "kernel base" else row.get("Kernel Base")
            if isinstance(kernel, int) and not isinstance(kernel, bool):
                kernel = hex(kernel)
            if isinstance(kernel, str) and re.fullmatch(r"0[xX][0-9a-fA-F]+", kernel):
                evidence.add("kernel_base", kernel, ref)
            continue
        if plugin == "process_review":
            kind = row.get("Kind")
            value = row.get("Value")
            if pid and isinstance(kind, str) and kind in REVIEW_LABELS and kind not in {"memory_profile", "kdbg"}:
                if kind == "private_pe":
                    if not isinstance(value, str) or not re.fullmatch(r"0x[\da-fA-F]{1,16}-0x[\da-fA-F]{1,16}", value):
                        continue
                    start, end = (int(v, 16) for v in value.split("-"))
                    if end < start:
                        continue
                    value = f"{end-start+1:#x} bytes · {value} · fin - inicio {end-start:#x}"
                evidence.add(kind, value, ref, pid=pid,
                             certainty="inferred" if kind in {"hidden_process", "memory_family"} else "observed")
            continue
        if pid is not None:
            evidence.add("pid", pid, ref, pid=pid, timestamp=timestamp)
        if plugin == "netscan":
            host = row.get("ForeignAddr") or row.get("RemoteAddr")
            port = row.get("ForeignPort") or row.get("RemotePort")
            if isinstance(host, str) and port and str(port).isdigit():
                try:
                    peer = ip_address(host)
                    evidence.add("socket_peer", f"[{peer}]:{port}", ref, pid=pid, timestamp=timestamp)
                except ValueError:
                    pass
        for kind, aliases in _FIELDS[plugin].items():
            value = next((row[key] for key in aliases if row.get(key) is not None), None)
            if kind == "command_line" and isinstance(value, str):
                value = _SECRET_SWITCH.sub("[REDACTED_SECRET]", value)
            if kind in {"module_base", "memory_region"} and isinstance(value, int) and not isinstance(value, bool):
                value = hex(value)
            evidence.add(kind, value, ref, pid=pid, timestamp=timestamp)
    if "ntbuildlab" in info:
        build, number = info["ntbuildlab"]
        match = re.search(r"\.(amd64|x86)\w*\.win([78])sp(\d+)\b", build.replace("_", " "), re.I)
        if match and info.get("ntproducttype", ("NtProductWinNt",))[0] == "NtProductWinNt":
            arch = "x64" if match[1].lower() == "amd64" else "x86"
            evidence.add("memory_profile", f"Win{match[2]}SP{match[3]}{arch}",
                         f"windows.info, fila {number} · NTBuildLab {build}", certainty="inferred")
    return evidence.finish()


_DUMP_PLUGINS = {
    "process_review": "process_review.ProcessReview",
    "info": "windows.info.Info", "pstree": "windows.pstree.PsTree",
    "netscan": "windows.netscan.NetScan", "svcscan": "windows.svcscan.SvcScan",
    "pslist": "windows.pslist.PsList", "cmdline": "windows.cmdline.CmdLine",
    "dlllist": "windows.dlllist.DllList", "malfind": "windows.malfind.Malfind",
    "filescan": "windows.filescan.FileScan", "modules": "windows.modules.Modules",
}


def memory_diagnostics(evidence: CaseEvidence) -> tuple[str, ...]:
    if evidence.source != "memory" or not evidence.disk_backed:
        return ()
    return tuple(note for note in evidence.limitations if not note.startswith("Fuente de memoria:")
                 and not note.endswith("resultados recuperados de la caché local."))


@dataclass(frozen=True)
class MemoryDump:
    path: Path
    name: str
    sha256: str
    size: int
    modified: int

    def evidence(self, observations=(), notes=()) -> CaseEvidence:
        return CaseEvidence("memory", self.name, self.sha256, self.size, tuple(observations), tuple(notes), disk_backed=True)


def resolve_local_path(raw: str | Path) -> Path:
    text = os.fspath(raw)
    if os.name == "nt":
        unix = text.replace("\\", "/")
        if mounted := re.fullmatch(r"/mnt/([A-Za-z])(/.*)?", unix):
            text = f"{mounted[1]}:{mounted[2] or '/'}"
        elif text.startswith("/") and _kali():
            text = "//wsl.localhost/kali-linux" + text
    elif os.environ.get("WSL_DISTRO_NAME") and re.match(r"^[A-Za-z]:[/\\]", text):
        path = PureWindowsPath(text)
        text = f"/mnt/{path.drive[0].lower()}/" + "/".join(path.parts[1:])
    return Path(text).expanduser().resolve(strict=True)


def register_memory_dump(path: str | Path, *, root: Path | None = None) -> MemoryDump:
    path = resolve_local_path(path)
    if root is not None and not path.is_relative_to(root):
        raise ForensicInputError("El volcado debe estar dentro de la carpeta local de evidencia configurada.")
    stat = path.stat()
    if not path.is_file() or path.suffix.lower() not in {".mem", ".vmem"} or stat.st_size == 0:
        raise ForensicInputError("El volcado está vacío o no es un archivo regular.")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    final = path.stat()
    if (final.st_size, final.st_mtime_ns) != (stat.st_size, stat.st_mtime_ns):
        raise ForensicInputError("El volcado cambió mientras se calculaba su huella.")
    return MemoryDump(path, clean_text(AegisDoc(), path.name), digest, stat.st_size, stat.st_mtime_ns)


def _domain_hits(data, domains):
    # Exact literals only. Never collect neighbouring strings from the dump.
    for domain in domains:
        for encoding, width in (("utf-16-le", 2), ("ascii", 1)):
            needle = domain.encode(encoding)
            start = 0
            while (offset := data.find(needle, start)) >= 0:
                end = offset + len(needle)
                edges = (data[max(0, offset-width):offset], data[end:end+width])
                if not any(re.fullmatch(r"[a-zA-Z0-9_.-]", b.decode(encoding, "ignore")) for b in edges):
                    yield Observation("memory_domain_literal", domain, f"Literal {encoding} · offset {offset:#x}")
                    break
                start = end
            else:
                continue
            break


def correlate_memory_domains(case, dump: MemoryDump | bytes):
    """Check a bounded set of hash-linked indicators in the matching memory image."""
    domains = list(dict.fromkeys(f.value for item in case if item.source == "sample"
                                 for f in item.observations if f.kind == "sample_c2_intel"))[:8]
    if not domains:
        return case
    digest = dump.sha256 if isinstance(dump, MemoryDump) else hashlib.sha256(dump).hexdigest()
    source = next((item for item in case if item.disk_backed and item.source == "memory"
                   and item.sha256 == digest), None)
    if not source:
        return case
    if isinstance(dump, MemoryDump):
        with dump.path.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            if (stat.st_size, stat.st_mtime_ns) != (dump.size, dump.modified):
                raise ForensicInputError("El volcado cambió. Vuelve a incorporarlo al caso.")
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                hits = tuple(_domain_hits(data, domains))
    else:
        hits = tuple(_domain_hits(dump, domains))
    updated = replace(source, observations=tuple(dict.fromkeys((*source.observations, *hits))))
    return tuple(updated if item is source else item for item in case)


def analyze_memory_dump(
    path: Path | MemoryDump, *, symbols: Path | None = None, plugins: tuple[str, ...] = INITIAL_DUMP_PLUGINS,
    cache_dir: Path | None = None, progress=None, tool_progress=None, timeout: int | None = None,
) -> CaseEvidence:
    """Ejecuta plugins fijos sobre el archivo original y guarda solo observaciones filtradas."""
    dump = path if isinstance(path, MemoryDump) else register_memory_dump(path)
    stat = dump.path.stat()
    if (stat.st_size, stat.st_mtime_ns) != (dump.size, dump.modified):
        raise ForensicInputError("El volcado cambió. Vuelve a incorporarlo al caso.")
    if not set(plugins) <= _DUMP_PLUGINS.keys():
        raise ForensicInputError("Plugin de memoria fuera de la lista permitida.")
    if timeout is None:
        timeout = 300 if dump.size >= 1024**3 else 60
    if not 30 <= timeout <= 900:
        raise ForensicInputError("El plazo por plugin de memoria debe estar entre 30 y 900 segundos.")
    if symbols is not None:
        try:
            symbols = resolve_local_path(symbols)
        except OSError:
            return dump.evidence(notes=(f"La ruta de símbolos no se pudo abrir. {_SYMBOLS_GUIDANCE} {_EXPORT_GUIDANCE}",))
        if not symbols.is_dir():
            return dump.evidence(notes=(f"La ruta de símbolos no es un directorio. {_SYMBOLS_GUIDANCE} {_EXPORT_GUIDANCE}",))
    observations, notes = [], []
    command = forensic_tool("volatility3", "vol3", "vol", progress=tool_progress)
    in_kali = is_kali_command(command)
    backend = "WSL · Kali (kali-linux)" if in_kali else "Local"
    cache_dir = cache_dir if cache_dir is not None else PROJECT_ROOT / "data" / "dfir_cache"
    identity = hashlib.sha256(f"v3|{symbols}|{command}".encode()).hexdigest()[:16]
    with tempfile.TemporaryDirectory(prefix="sovereignsec-memory-") as scratch:
        # Keep the offline symbol index between questions. Rebuilding thousands
        # of Windows symbol entries for every plugin can exhaust its timeout.
        index = cache_dir / f"volatility-symbols-{identity}"
        try:
            index.mkdir(parents=True, exist_ok=True)
            index_path = backend_path(command, index.resolve())
        except (OSError, ValueError):
            index_path = backend_path(command, Path(scratch))
        config = Path(scratch) / "vol.json"
        config.write_text("{}", encoding="utf-8")
        for plugin in dict.fromkeys(plugins):
            entry = _DUMP_PLUGINS[plugin]
            if progress:
                progress(plugin)
            cache_plugin = "process_review_v2" if plugin == "process_review" else plugin
            cached = cache_dir / f"{dump.sha256}-{identity}-{cache_plugin}.json"
            try:
                if cached.is_file() and cached.stat().st_size <= MAX_EVIDENCE_BYTES:
                    fields = json.loads(cached.read_text(encoding="utf-8"))
                    rows = tuple(Observation(**field) for field in fields)
                    if rows:
                        observations.extend(rows)
                        notes.append(f"{entry}: resultados recuperados de la caché local.")
                        continue
            except (OSError, ValueError, TypeError):
                pass
            if not command:
                notes.append(f"{entry} no entregó resultados. Volatility 3 no está disponible en Local ni en WSL · Kali. "
                             f"Instala Volatility 3 en uno de esos entornos. {_EXPORT_GUIDANCE}")
                continue
            context = f"{entry} · {backend}"
            try:
                bounded, host_timeout = bounded_command(command, timeout)
                argv = [*bounded, "--offline", "--parallelism", "off", "--cache-path", index_path,
                        "-c", backend_path(command, config), "-q", "-r", "json", "-f", backend_path(command, dump.path)]
                if symbols is not None:
                    argv.extend(["-s", backend_path(command, symbols)])
                if plugin == "process_review":
                    argv.extend(["-p", backend_path(command, Path(__file__).resolve().parent / "vol_plugins")])
                with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                    run = subprocess.run([*argv, entry], cwd=None if in_kali else scratch, stdin=subprocess.DEVNULL,
                                         stdout=output, stderr=errors, shell=False, timeout=host_timeout)
                    output.seek(0)
                    data = output.read(MAX_EVIDENCE_BYTES + 1)
                    errors.seek(0, os.SEEK_END)
                    errors.seek(max(0, errors.tell() - 32768))
                    diagnostic = errors.read(32768).lower() + data[:4096].lower()
                if in_kali and run.returncode in {124, 137}:
                    raise subprocess.TimeoutExpired(entry, timeout)
                if run.returncode:
                    if b"symbol_table_name" in diagnostic:
                        notes.append(f"{context} no entregó resultados. Faltan símbolos compatibles de Windows. "
                                     f"{_SYMBOLS_GUIDANCE} {_EXPORT_GUIDANCE}")
                        continue
                    if any(marker in diagnostic for marker in (b"layer_name", b"unknown file format", b"invalid address")):
                        notes.append(f"{context} no entregó resultados. Volatility no pudo abrir una capa de memoria válida. "
                                     f"Comprueba que el volcado de Windows esté completo y que su formato sea compatible. {_EXPORT_GUIDANCE}")
                    else:
                        notes.append(f"{context} no entregó resultados. Volatility terminó con código {run.returncode}. "
                                     f"Comprueba la instalación de ese backend y que el plugin esté disponible. {_EXPORT_GUIDANCE}")
                    continue
                if not data.strip() or data.strip() == b"[]":
                    if plugin == "process_review" and data.strip() == b"[]":
                        notes.append(f"{context} no encontró candidatos con la comprobación de EPROCESS x64. "
                                     "La cobertura depende de las páginas disponibles y la estructura del kernel.")
                        continue
                    notes.append(f"{context} no produjo filas. Comprueba el alcance del volcado. {_EXPORT_GUIDANCE}")
                    continue
                parsed = parse_volatility(data, dump.name, plugin)
                if not parsed.observations:
                    notes.append(f"{context} produjo filas sin observaciones utilizables. {_EXPORT_GUIDANCE}")
                observations.extend(parsed.observations)
                notes.extend(parsed.limitations)
                if parsed.observations:
                    try:
                        cache_dir.mkdir(parents=True, exist_ok=True)
                        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache_dir, delete=False) as tmp:
                            pending = Path(tmp.name)
                            json.dump([asdict(item) for item in parsed.observations], tmp, ensure_ascii=False)
                        pending.replace(cached)
                    except OSError:
                        notes.append("La caché local no está disponible para escritura.")
            except subprocess.TimeoutExpired:
                notes.append(f"{context} superó su plazo de {timeout} segundos. Aumenta el plazo por plugin. {_EXPORT_GUIDANCE}")
            except ForensicInputError as error:
                notes.append(f"{context} no produjo una salida utilizable. {error} {_EXPORT_GUIDANCE}")
            except (ValueError, OSError, subprocess.SubprocessError):
                notes.append(f"{context} no entregó resultados. Revisa el acceso al volcado y el lanzador de Volatility 3. {_EXPORT_GUIDANCE}")
    return dump.evidence(observations, notes)
