"""Adaptador de exportaciones JSON de Volatility 3, sin abrir un dump como ejecutable."""

import csv
import json
import os
import re
import hashlib
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import PureWindowsPath
from pathlib import Path

from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import PROJECT_ROOT
from src.tools.dfir_evidence import CaseEvidence, EvidenceBuilder, Observation, clean_text
from src.tools.dfir_native import _kali, backend_path, bounded_command, forensic_tool, is_kali_command
from src.tools.pcap_ingestor import ForensicInputError, MAX_EVIDENCE_BYTES

MEMORY_PLUGINS = ("info", "pslist", "pstree", "cmdline", "netscan", "dlllist", "malfind", "svcscan", "modules", "filescan")
DEFAULT_DUMP_PLUGINS = ("info", "pstree", "netscan", "svcscan")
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


def parse_volatility(
    data: bytes, filename: str, plugin: str, *, aegisdoc: AegisDoc | None = None,
) -> CaseEvidence:
    if plugin not in MEMORY_PLUGINS:
        raise ForensicInputError("Plugin de Volatility no compatible.")
    evidence = EvidenceBuilder("memory", filename, data, aegisdoc)
    evidence.limitations.append(f"Fuente de memoria: exportación declarada de Volatility 3 windows.{plugin}.")
    for number, row in enumerate(_rows(data), 1):
        if number > 5000:
            evidence.limitations.append("Se examinaron las primeras 5000 filas de la exportación.")
            break
        ref = f"windows.{plugin}, fila {number}"
        pid = row.get("PID")
        pid = str(pid) if isinstance(pid, (int, str)) and re.fullmatch(r"[0-9]{1,10}", str(pid)) else None
        if pid is not None:
            ref += f", PID {pid}"
        timestamp = _utc(row.get("CreateTime") or row.get("Created"))
        if plugin == "info":
            label = str(row.get("Variable", "")).strip().lower()
            kernel = row.get("Value") if label == "kernel base" else row.get("Kernel Base")
            if isinstance(kernel, int) and not isinstance(kernel, bool):
                kernel = hex(kernel)
            if isinstance(kernel, str) and re.fullmatch(r"0[xX][0-9a-fA-F]+", kernel):
                evidence.add("kernel_base", kernel, ref)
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
    return evidence.finish()


_DUMP_PLUGINS = {
    "info": "windows.info.Info", "pstree": "windows.pstree.PsTree",
    "netscan": "windows.netscan.NetScan", "svcscan": "windows.svcscan.SvcScan",
    "pslist": "windows.pslist.PsList", "cmdline": "windows.cmdline.CmdLine",
    "dlllist": "windows.dlllist.DllList", "malfind": "windows.malfind.Malfind",
    "filescan": "windows.filescan.FileScan", "modules": "windows.modules.Modules",
}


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
    if not path.is_file() or path.suffix.lower() != ".mem" or stat.st_size == 0:
        raise ForensicInputError("El volcado está vacío o no es un archivo regular.")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    final = path.stat()
    if (final.st_size, final.st_mtime_ns) != (stat.st_size, stat.st_mtime_ns):
        raise ForensicInputError("El volcado cambió mientras se calculaba su huella.")
    return MemoryDump(path, clean_text(AegisDoc(), path.name), digest, stat.st_size, stat.st_mtime_ns)


def analyze_memory_dump(
    path: Path | MemoryDump, *, symbols: Path | None = None, plugins: tuple[str, ...] = DEFAULT_DUMP_PLUGINS,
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
        symbols = resolve_local_path(symbols)
        if not symbols.is_dir():
            raise ForensicInputError("La ruta de símbolos debe ser un directorio local de confianza.")
    observations, notes = [], []
    command = forensic_tool("volatility3", "vol3", "vol", progress=tool_progress)
    in_kali = is_kali_command(command)
    cache_dir = cache_dir if cache_dir is not None else PROJECT_ROOT / "data" / "dfir_cache"
    identity = hashlib.sha256(f"v1|{symbols}|{command}".encode()).hexdigest()[:16]
    with tempfile.TemporaryDirectory(prefix="sovereignsec-memory-") as scratch:
        config = Path(scratch) / "vol.json"
        config.write_text("{}", encoding="utf-8")
        for plugin in dict.fromkeys(plugins):
            entry = _DUMP_PLUGINS[plugin]
            if progress:
                progress(plugin)
            cached = cache_dir / f"{dump.sha256}-{identity}-{plugin}.json"
            try:
                if cached.is_file() and cached.stat().st_size <= MAX_EVIDENCE_BYTES:
                    fields = json.loads(cached.read_text(encoding="utf-8"))
                    observations.extend(Observation(**field) for field in fields)
                    notes.append(f"{entry}: resultados recuperados de la caché local.")
                    continue
            except (OSError, ValueError, TypeError):
                pass
            if not command:
                notes.append(f"{entry} no entregó resultados. Instala Volatility o incorpora su exportación.")
                continue
            try:
                bounded, host_timeout = bounded_command(command, timeout)
                argv = [*bounded, "--offline", "--parallelism", "off", "--cache-path", backend_path(command, Path(scratch)),
                        "-c", backend_path(command, config), "-q", "-r", "json", "-f", backend_path(command, dump.path)]
                if symbols is not None:
                    argv.extend(["-s", backend_path(command, symbols)])
                with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                    run = subprocess.run([*argv, entry], cwd=None if in_kali else scratch, stdin=subprocess.DEVNULL,
                                         stdout=output, stderr=errors, shell=False, timeout=host_timeout)
                    output.seek(0)
                    data = output.read(MAX_EVIDENCE_BYTES + 1)
                    errors.seek(max(0, errors.tell() - 32768))
                    diagnostic = errors.read(32768).lower() + data[:4096].lower()
                if in_kali and run.returncode in {124, 137}:
                    raise subprocess.TimeoutExpired(entry, timeout)
                if run.returncode:
                    if b"symbol_table_name" in diagnostic:
                        notes.append(f"{entry} no entregó resultados. Volatility requiere símbolos locales "
                                     "de la compilación de Windows del volcado.")
                        continue
                    raise ForensicInputError("Plugin indisponible.")
                parsed = parse_volatility(data, dump.name, plugin)
                if not parsed.observations:
                    notes.append(f"{entry} no produjo observaciones utilizables.")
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
                notes.append(f"{entry} superó su plazo de {timeout} segundos.")
            except (ValueError, OSError, subprocess.SubprocessError):
                notes.append(f"{entry} no entregó resultados. Revisa el formato y los símbolos locales compatibles.")
    return dump.evidence(observations, notes)
