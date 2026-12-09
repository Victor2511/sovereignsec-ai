"""Adaptadores forenses offline y aprovisionamiento de paquetes fijos en Kali."""

import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from importlib.util import find_spec
from pathlib import Path
from pathlib import PureWindowsPath
from threading import Lock

from src.runtime.profile_manager import load_environment


_PACKAGES = {
    "tshark": "tshark", "tcpdump": "tcpdump", "capinfos": "wireshark-common",
    "vol": "volatility3", "volatility3": "volatility3", "vol3": "volatility3",
    "strings": "binutils", "yara": "yara", "upx": "upx-ucl", "upx-ucl": "upx-ucl",
}
_COMMANDS = tuple(_PACKAGES)
KALI_BACKEND = "WSL · Kali (kali-linux)"
LOCAL_BACKEND = "Local"
_APT_ALLOWLIST = frozenset(_PACKAGES.values()) | {"python3-yara"}
_INSTALL_LOCK = Lock()
_UPDATE_INTERVAL = 3600
_RETRY_INTERVAL = 900
_apt_updated: float | None = None
_apt_attempts: dict[str, float] = {}
_apt_update_failed: float | None = None


@lru_cache(maxsize=1)
def _kali() -> tuple[str, ...]:
    if os.name != "nt" or not (launcher := shutil.which("wsl.exe")):
        return ()
    try:
        result = subprocess.run([launcher, "--list", "--quiet"], capture_output=True, timeout=8, check=True)
        decoded = result.stdout.decode("utf-16-le", "ignore") if b"\0" in result.stdout else result.stdout.decode("utf-8", "replace")
        distro = next((line.strip("\ufeff \r") for line in decoded.splitlines()
                       if line.strip("\ufeff \r").casefold() == "kali-linux"), None)
        return (launcher, "--distribution", distro, "--exec") if distro else ()
    except (OSError, subprocess.SubprocessError):
        return ()


def _wsl_tool(name: str) -> tuple[str, ...]:
    prefix = _kali()
    if not prefix or name not in _PACKAGES:
        return ()
    try:
        result = subprocess.run([*prefix, "/usr/bin/which", name], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=12, check=True)
        path = result.stdout.strip()
        if path in {f"/usr/bin/{name}", f"/usr/sbin/{name}", f"/usr/local/bin/{name}"}:
            return (*prefix, path)
        return ()
    except (OSError, subprocess.SubprocessError):
        return ()


def _tool(name: str) -> tuple[str, ...]:
    if name not in _PACKAGES:
        return ()
    if name in {"vol", "volatility3", "vol3"}:
        if find_spec("volatility3") is not None:
            return (sys.executable, "-I", "-c",
                    "import sys; from volatility3.cli import main; sys.argv[0] = 'volatility3'; main()")
        # El ejecutable genérico «vol» también lo proporciona Volatility 2.
        if name == "vol":
            return ()
    located = shutil.which(name)
    if located:
        path = Path(located)
        if path.is_absolute() and (os.name != "nt" or (path.suffix.lower() == ".exe" and path.parent != Path.cwd())):
            return (str(path.resolve()),)
    if name in {"tshark", "capinfos"} and os.name == "nt":
        candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / f"{name}.exe"
        if candidate.is_file():
            return (str(candidate),)
    return _wsl_tool(name)


def _run_apt(prefix: tuple[str, ...], args: tuple[str, ...], *, timeout: int) -> bool:
    argv = [*prefix, "/usr/bin/timeout", "--kill-after=15s", str(timeout), "/usr/bin/sudo", "-n",
            "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get",
            "-o", "DPkg::Lock::Timeout=30", "-o", "Acquire::Retries=1",
            "-o", "Acquire::http::Timeout=20", "-o", "Acquire::https::Timeout=20", *args]
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=timeout + 25, shell=False)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def forensic_tool(*names: str, progress=None) -> tuple[str, ...]:
    """Resuelve una capacidad offline. Solo instala un paquete fijo si el operador lo habilitó."""
    if not names or any(name not in _PACKAGES for name in names):
        return ()
    for name in names:
        if command := _tool(name):
            return command
    package = _PACKAGES[names[0]]
    if any(_PACKAGES[name] != package for name in names):
        return ()
    return _provision(package, lambda: next((cmd for name in names if (cmd := _wsl_tool(name))), ()), progress)


def _provision(package: str, detect, progress) -> tuple[str, ...]:
    if package not in _APT_ALLOWLIST:
        return ()
    if load_environment().get("DFIR_WSL_AUTO_INSTALL") != "1" or not (prefix := _kali()):
        return ()

    global _apt_updated, _apt_update_failed
    with _INSTALL_LOCK:
        if command := detect():
            return command
        now = time.monotonic()
        last = _apt_attempts.get(package)
        if last is not None and now - last < _RETRY_INTERVAL:
            return ()
        if _apt_update_failed is not None and now - _apt_update_failed < _RETRY_INTERVAL:
            return ()
        if progress:
            progress(f"Kali · preparando {package}")
        if _apt_updated is None or now - _apt_updated >= _UPDATE_INTERVAL:
            if not _run_apt(prefix, ("-o", "APT::Update::Error-Mode=any", "update"), timeout=120):
                _apt_update_failed = time.monotonic()
                if progress:
                    progress("Kali · apt no pudo actualizar el índice; se conserva el análisis disponible.")
                return ()
            _apt_updated = time.monotonic()
            _apt_update_failed = None
        success = _run_apt(prefix, ("install", "-y", "--no-install-recommends", "--no-remove", package), timeout=300)
        _apt_attempts[package] = time.monotonic()
        if success and (command := detect()):
            return command
        if progress:
            progress(f"Kali · {package} indisponible; se conserva el análisis disponible.")
    return ()


def tool_inventory() -> dict[str, str]:
    from src.tools.reverse_exports import installed_reverse_tools
    from src.tools.upx_isolation import find_upx

    prefix = _kali()
    auto_install = load_environment().get("DFIR_WSL_AUTO_INSTALL") == "1"
    statuses = {
        "Entorno local": "Disponible",
        "Distribución WSL": KALI_BACKEND if prefix else "Kali no detectada",
        "DFIR_WSL_AUTO_INSTALL": ("1 · habilitado; requiere sudo no interactivo en Kali" if auto_install
                                  else "0 · deshabilitado"),
    }
    for name in _COMMANDS:
        if name in {"vol", "volatility3", "vol3"}:
            continue
        command = _tool(name)
        label = "YARA CLI" if name == "yara" else name
        if is_kali_command(command):
            statuses[label] = KALI_BACKEND
        elif command:
            statuses[label] = f"{LOCAL_BACKEND} + {KALI_BACKEND}" if prefix and _wsl_tool(name) else LOCAL_BACKEND
        else:
            statuses[label] = "No disponible"
    if find_upx() and statuses["upx"] == "No disponible":
        statuses["upx"] = LOCAL_BACKEND
    for name, installed in installed_reverse_tools().items():
        statuses[name] = ("Instalación detectada · admite importación JSON" if installed
                          else "Ejecutable sin detectar · admite importación JSON")
    for name in ("dpkt", "scapy", "pyshark", "pefile", "yara", "volatility3"):
        statuses[f"Python · {name}"] = LOCAL_BACKEND if find_spec(name) else "No disponible"
    if prefix:
        probe = ("import importlib.util,json;"
                 "print(json.dumps([n for n in ('dpkt','scapy','pyshark','pefile','yara','volatility3') "
                 "if importlib.util.find_spec(n)]))")
        try:
            result = subprocess.run([*prefix, "/usr/bin/python3", "-I", "-c", probe], capture_output=True,
                                    timeout=12, check=True)
            for name in json.loads(result.stdout):
                label = f"Python · {name}"
                if label in statuses:
                    statuses[label] = f"{LOCAL_BACKEND} + {KALI_BACKEND}" if statuses[label] == LOCAL_BACKEND else KALI_BACKEND
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    statuses["Volatility 3"] = statuses["Python · volatility3"]
    if statuses["Volatility 3"] == "No disponible":
        command = _tool("volatility3") or _tool("vol3")
        if is_kali_command(command):
            statuses["Volatility 3"] = KALI_BACKEND
        elif command:
            statuses["Volatility 3"] = LOCAL_BACKEND
    return statuses


def is_kali_command(command: tuple[str, ...]) -> bool:
    return len(command) >= 5 and command[1] == "--distribution" and command[3] == "--exec"


def backend_path(command: tuple[str, ...], path: Path) -> str:
    if not is_kali_command(command):
        return str(path)
    windows_path = PureWindowsPath(path)
    if windows_path.drive.startswith("\\\\"):
        server, _, distro = windows_path.drive[2:].partition("\\")
        if server.casefold() in {"wsl.localhost", "wsl$"}:
            if distro.casefold() != command[2].casefold():
                raise ValueError("La ruta pertenece a otra distribución WSL.")
            return "/" + "/".join(windows_path.parts[1:])
    result = subprocess.run([*command[:-1], "/usr/bin/wslpath", "-a", "-u", str(path)],
                            capture_output=True, text=True, encoding="utf-8", errors="strict", timeout=10, check=True)
    target = result.stdout.rstrip("\r\n")
    if not target.startswith("/") or "\n" in target:
        raise ValueError("WSL no pudo traducir la ruta de evidencia.")
    return target


def bounded_command(command: tuple[str, ...], seconds: int) -> tuple[tuple[str, ...], int]:
    if not is_kali_command(command):
        return command, seconds
    return (*command[:3], "--cd", "/", *command[3:-1], "/usr/bin/timeout",
            "--kill-after=5s", str(seconds), command[-1]), seconds + 10


def _run_file(executable: tuple[str, ...], arguments: list[str], data: bytes, *, suffix: str, limit: int) -> bytes:
    with tempfile.TemporaryDirectory(prefix="sovereignsec-dfir-") as temporary:
        path = Path(temporary) / f"evidence{suffix}"
        path.write_bytes(data)
        target = backend_path(executable, path)
        command, timeout = bounded_command(executable, 30)
        with tempfile.TemporaryFile() as output:
            result = subprocess.run([*command, *(target if item == "{input}" else item for item in arguments)],
                                    cwd=None if is_kali_command(executable) else temporary,
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                    shell=False, timeout=timeout)
            if result.returncode or output.tell() > limit:
                raise RuntimeError("La herramienta no produjo una salida utilizable.")
            output.seek(0)
            return output.read(limit)


_FIELDS = (
    "frame.number", "tcp.stream", "udp.stream", "tcp.len", "http.request.method", "http.request.uri",
    "http.response.code", "http.request_in", "http.content_length", "smb2.filename", "smb2.write_length",
    "smb2.write.count", "smb2.response_to", "http.user_agent", "smb2.tree",
    "smb2.cmd", "smb2.flags.response", "smb2.nt_status", "frame.time_epoch",
)


def _capture_inventory(data: bytes, evidence) -> None:
    if not (command := _tool("capinfos")):
        return
    try:
        raw = _run_file(command, ["-T", "-r", "-c", "{input}"], data, suffix=".pcap", limit=4096)
        _, _, count = raw.decode("utf-8", "replace").strip().rpartition("\t")
        if count.isdecimal():
            evidence.add("capture_packet_count", count, "Capinfos · número de paquetes en el archivo")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        pass


def _tcpdump_inventory(data: bytes, max_packets: int, evidence, progress) -> None:
    if not (command := forensic_tool("tcpdump", progress=progress)):
        return
    try:
        raw = _run_file(command, ["-nn", "-tt", "-q", "-c", str(min(max_packets, 10000)), "-r", "{input}"],
                        data, suffix=".pcap", limit=4 * 1024 * 1024)
        count = sum(line.split(b" ", 1)[0].replace(b".", b"", 1).isdigit() for line in raw.splitlines())
        evidence.add("capture_decoded_packets", count, "TCPDump offline · tramas con marca de tiempo")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        pass


def inspect_tshark(data: bytes, max_packets: int, evidence, *, progress=None) -> None:
    executable = forensic_tool("tshark", progress=progress)
    _capture_inventory(data, evidence)
    if not executable:
        _tcpdump_inventory(data, max_packets, evidence, progress)
        evidence.limitations.append("TShark no está instalado. Se usó el analizador local de paquetes.")
        return
    try:
        arguments = ["-n", "-r", "{input}", "-2", "-c", str(max_packets), "-Y", "tcp || udp",
                     "-T", "fields", "-E", "separator=/t", "-E", "quote=d", "-E", "occurrence=f"]
        arguments.extend(value for field in _FIELDS for value in ("-e", field))
        raw = _run_file(executable, arguments, data, suffix=".pcap", limit=16 * 1024 * 1024)
        rows = csv.reader(io.StringIO(raw.decode("utf-8", "replace"), newline=""), delimiter="\t")
        requests: dict[str, str] = {}
        writes: dict[tuple[str, str], str] = {}
        streams = {}
        for row in rows:
            if len(row) != len(_FIELDS):
                continue
            (frame, tcp, udp, tcp_len, method, uri, status, parent, length, filename, sent, received,
             smb_parent, agent, tree, smb_cmd, smb_response, smb_status, epoch) = row
            if not frame.isdecimal():
                continue
            try:
                timestamp = datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError):
                timestamp = None
            stream = f"tcp.stream == {tcp}" if tcp.isdecimal() else f"udp.stream == {udp}" if udp.isdecimal() else ""
            ref = f"TShark trama {frame}" + (f", {stream}" if stream else "")
            if stream:
                count, first, total, _ = streams.get(stream, (0, frame, 0, frame))
                streams[stream] = count + 1, first, total + (int(tcp_len) if tcp_len.isdecimal() else 0), frame
            if agent:
                evidence.add("http_user_agent", agent, f"{ref}, User-Agent observado", timestamp=timestamp)
            is_request = smb_response.casefold() in {"0", "false"}
            is_response = smb_response.casefold() in {"1", "true"}
            if is_request and tree.startswith("\\\\") and smb_cmd in {"3", "0x0003"}:
                if tree.startswith("\\\\\\\\"):
                    tree = tree.replace("\\\\", "\\")
                evidence.add("unc_path", tree, f"{ref}, solicitud SMB2 Tree Connect", timestamp=timestamp)
            if is_request and filename and smb_cmd in {"5", "0x0005"}:
                evidence.add("smb_filename", filename, f"{ref}, solicitud SMB2 CREATE", timestamp=timestamp)
            if method and uri.startswith("/"):
                path = uri.split("?", 1)[0].split("#", 1)[0]
                requests[frame] = path
                evidence.add("http_path", path, f"{ref}, HTTP {method}")
            if status.isdecimal() and parent in requests:
                advertised = f", Content-Length declarado {length}" if length.isdecimal() else ""
                evidence.add("http_header_exchange", requests[parent], f"{ref}, solicitud {parent}, HTTP {status}{advertised}")
            if filename and sent.isdecimal() and tcp and smb_cmd in {"9", "0x0009"} and is_request:
                writes[tcp, frame] = filename
                evidence.add("smb_native", filename, f"{ref}, SMB2 WRITE: {sent} bytes declarados en la solicitud")
            if (tcp and smb_cmd in {"9", "0x0009"} and is_response
                and smb_status in {"0", "0x00000000"} and received.isdecimal() and int(received) > 0
                and (mapped := writes.get((tcp, smb_parent)))):
                evidence.add("smb_ack", mapped,
                             f"TShark trama {smb_parent} → {ref}, SMB2 WRITE confirmado: {received} bytes")
        for stream, (count, first, total, last) in streams.items():
            size = f", {total} bytes TCP en trama (incluye retransmisiones)" if stream.startswith("tcp.") else ""
            evidence.add("native_stream", stream, f"TShark tramas {first} a {last}: {count} tramas{size}")
        evidence.limitations.append("TShark procesó metadatos de red offline, sin resolución de nombres.")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, csv.Error):
        _tcpdump_inventory(data, max_packets, evidence, progress)
        evidence.limitations.append("TShark no produjo metadatos utilizables. Se conserva el análisis local.")


@dataclass(frozen=True)
class StringExtraction:
    lines: list[str]
    backend: str


def native_strings(data: bytes, *, progress=None) -> StringExtraction | None:
    executable = forensic_tool("strings", progress=progress)
    if not executable:
        return None
    raw = _run_file(executable, ["-a", "-n", "5", "-t", "x", "{input}"], data, suffix=".bin", limit=16 * 1024 * 1024)
    backend = KALI_BACKEND if is_kali_command(executable) else LOCAL_BACKEND
    return StringExtraction(raw.decode("ascii", "replace").splitlines(), backend)


def yara_wsl(data: bytes, rules: bytes, *, progress=None) -> list | None:
    """Evalúa YARA en el Python de Kali con includes y archivos compilados deshabilitados."""
    prefix = _kali()
    if not prefix:
        return None
    executable = (*prefix, "/usr/bin/python3")

    def detect():
        try:
            run = subprocess.run([*executable, "-I", "-c", "import yara"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, shell=False)
            return executable if run.returncode == 0 else ()
        except (OSError, subprocess.SubprocessError):
            return ()

    if not (detect() or _provision("python3-yara", detect, progress)):
        return None
    script = (
        "import json, pathlib, sys, yara\n"
        "try:\n"
        "    rules = yara.compile(source=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8-sig'), includes=False)\n"
        "    data = pathlib.Path(sys.argv[2]).read_bytes()\n"
        "    print(json.dumps([(m.rule, m.meta.get('family')) for m in rules.match(data=data, timeout=5)][:500]))\n"
        "except (yara.Error, UnicodeError):\n"
        "    sys.exit(2)\n"
    )
    with tempfile.TemporaryDirectory(prefix="sovereignsec-yara-") as directory:
        root = Path(directory)
        rule_file, sample = root / "rules.yar", root / "sample.bin"
        rule_file.write_bytes(rules)
        sample.write_bytes(data)
        command, timeout = bounded_command(executable, 20)
        try:
            run = subprocess.run(
                [*command, "-I", "-c", script, backend_path(executable, rule_file), backend_path(executable, sample)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=timeout, shell=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
    if run.returncode == 2:
        raise ValueError("YARA no pudo evaluar las reglas en Kali.")
    if run.returncode == 0:
        return json.loads(run.stdout)
    return None
