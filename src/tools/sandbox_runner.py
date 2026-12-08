"""Ejecuta herramientas locales de solo lectura con argumentos restringidos."""

import logging
import math
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from time import monotonic
from types import MappingProxyType
from uuid import uuid4

from src.runtime.profile_manager import PROJECT_ROOT

_AUDIT_LOG = logging.getLogger(__name__)
_FORBIDDEN_CHARACTERS = re.compile(r"""[;&|<>{}()\[\]#\x24\x60"'*?!%^~:\x00-\x1f\x7f]""")

# El proceso hijo solo informa si el archivo JSON es válido. No imprime su contenido.
_VALIDATE_JSON = """
import json
import sys
from pathlib import Path

def invalid_constant(_):
    raise ValueError()

try:
    workspace = Path.cwd()
    path = (workspace / sys.argv[1]).resolve(strict=True)
    if not path.is_relative_to(workspace) or not path.is_file():
        sys.exit(2)
    with path.open(encoding="utf-8-sig") as document:
        json.load(document, parse_constant=invalid_constant)
except (OSError, ValueError, RecursionError, RuntimeError):
    sys.exit(2)
print("JSON válido")
"""

ALLOWLIST = MappingProxyType({
    "python": ("-I", "-S", "--version"),
    "json-validate": ("-I", "-S", "-X", "utf8", "-c", _VALIDATE_JSON),
})


class CommandBlocked(PermissionError):
    """Comando o argumento fuera de la política de ejecución."""


class CommandTimedOut(TimeoutError):
    """El proceso se canceló al alcanzar el timeout."""


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: str


class SandboxRunner:
    def __init__(self, workspace: Path | str = PROJECT_ROOT, *, timeout: float = 10.0) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("El timeout debe ser un número finito y positivo.")
        self._workspace = Path(workspace).resolve(strict=True)
        if not self._workspace.is_dir():
            raise ValueError("El workspace debe ser un directorio.")
        self._timeout = timeout

    def _argv(self, tool: str, args: tuple[str, ...]) -> list[str]:
        if tool not in ALLOWLIST:
            raise CommandBlocked("Herramienta fuera de ALLOWLIST.")
        if any(not isinstance(arg, str) or _FORBIDDEN_CHARACTERS.search(arg) for arg in args):
            raise CommandBlocked("La lista de argumentos contiene caracteres prohibidos.")
        if tool == "python":
            if args != ("--version",):
                raise CommandBlocked("La herramienta python solo admite --version.")
            return [sys.executable, *ALLOWLIST[tool]]

        if len(args) != 1:
            raise CommandBlocked("Se requiere una sola ruta relativa a un archivo JSON.")
        relative = PureWindowsPath(args[0])
        if relative.anchor or ".." in relative.parts or relative.suffix.lower() != ".json":
            raise CommandBlocked("Se requiere una ruta JSON relativa dentro del workspace.")
        try:
            candidate = self._workspace.joinpath(*relative.parts).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise CommandBlocked("No se pudo validar la ruta dentro del workspace.") from None
        if not candidate.is_relative_to(self._workspace) or not candidate.is_file():
            raise CommandBlocked("El archivo debe ser regular y estar dentro del workspace.")
        return [sys.executable, *ALLOWLIST[tool], str(candidate.relative_to(self._workspace))]

    def run(self, tool: str, args: Sequence[str] = ()) -> CommandResult:
        """Registra el resultado sin incluir argumentos, rutas ni salida del proceso."""
        execution_id = uuid4().hex
        started = monotonic()
        audit_tool = tool if tool in ALLOWLIST else "unlisted"
        outcome = "blocked"
        returncode = None
        try:
            if isinstance(args, (str, bytes)):
                raise CommandBlocked("Proporciona los argumentos como una secuencia.")
            argv = self._argv(tool, tuple(args))
            outcome = "launch_error"
            environment = {"SystemRoot": os.environ["SystemRoot"]} if "SystemRoot" in os.environ else {}
            completed = subprocess.run(
                argv,
                cwd=self._workspace,
                env=environment,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                timeout=self._timeout,
                check=False,
            )
            returncode = completed.returncode
            outcome = "ok" if returncode == 0 else "failed"
            return CommandResult(returncode=returncode, stdout=completed.stdout)
        except subprocess.TimeoutExpired:
            outcome = "timeout"
            raise CommandTimedOut("La herramienta excedió el timeout configurado.") from None
        except CommandBlocked:
            raise
        except OSError:
            raise RuntimeError("No se pudo iniciar la herramienta autorizada.") from None
        finally:
            level = logging.INFO if outcome == "ok" else logging.WARNING
            _AUDIT_LOG.log(
                level, "execution_id=%s tool=%s outcome=%s returncode=%s elapsed_ms=%d",
                execution_id, audit_tool, outcome, returncode, int((monotonic() - started) * 1000),
            )
