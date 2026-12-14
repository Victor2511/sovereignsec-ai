"""Solo operaciones fijas de diagnóstico y verificación local de archivos."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from src.tools.dfir_native import bounded_command
from src.privacy.aegisdoc import AegisDoc
from src.red_team.scope import ScopePolicy


@dataclass(frozen=True)
class Receipt:
    argv: tuple[str, ...]
    timestamp: str
    duration_ms: int
    exit_code: int | None
    stdout: str
    stderr: str
    stdout_sha256: str
    stderr_sha256: str
    timed_out: bool


def _capture(argv, timeout, data=b"") -> Receipt:
    started = datetime.now(timezone.utc).isoformat()
    start = time.monotonic()
    code = None
    timed_out = False
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            code = subprocess.run(argv, shell=False, input=data, stdout=out, stderr=err, timeout=timeout).returncode
            timed_out = code in (124, 137)
        except subprocess.TimeoutExpired:
            timed_out = True
        except OSError:
            err.write(b"Executable unavailable")
        duration = round((time.monotonic() - start) * 1000)
        previews, hashes = [], []
        for stream in (out, err):
            stream.seek(0)
            digest = sha256()
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
            hashes.append(digest.hexdigest())
            stream.seek(0)
            raw = stream.read(4096)
            encoding = "utf-16-le" if b"\0" in raw else "utf-8"
            preview = raw.decode(encoding, "replace").strip()
            if "/usr/bin/apt-get" in argv:
                preview = re.sub(r"\S+://\S+", "[origen]", preview)
            previews.append(AegisDoc().sanitize(preview).sanitized_context)
    return Receipt(tuple(argv), started, duration, code, *previews, *hashes, timed_out)


def local_digest(data: bytes) -> Receipt:
    return _capture((sys.executable, "-I", "-c",
                     "import hashlib,sys;print(hashlib.file_digest(sys.stdin.buffer,'sha256').hexdigest())"),
                    15, data)


def kali_check(distro: str, operation: str, *, data=b"", policy: ScopePolicy | None = None) -> Receipt:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", distro):
        raise ValueError("Distribución WSL inválida.")
    launcher = (str(Path(os.environ.get("SystemRoot", "")) / "System32" / "wsl.exe")
                if os.name == "nt" else shutil.which("wsl.exe"))
    if not launcher or not Path(launcher).is_absolute():
        raise ValueError("WSL no está disponible.")
    commands = {
        "sha256": ("/usr/bin/sha256sum",),
        "jq": ("/usr/bin/jq", "--version"),
        "json": ("/usr/bin/jq", "-e", "type"),
    }
    seconds = 15
    if operation in {"update", "install-jq"}:
        if not policy or not policy.auto_install or policy.profile != "audit":
            raise ValueError("El alcance no permite instalar jq.")
        seconds = 180
        args = ("update",) if operation == "update" else ("install", "-y", "--no-install-recommends", "jq")
        command = ("/usr/bin/sudo", "-n", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get",
                   "-o", "DPkg::Lock::Timeout=30", *args)
    elif operation in commands:
        command = commands[operation]
    else:
        raise ValueError("Operación de diagnóstico desconocida.")
    argv, timeout = bounded_command((launcher, "--distribution", distro, "--exec", command[0]), seconds)
    return _capture((*argv, *command[1:]), timeout, data)
