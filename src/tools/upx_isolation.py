"""Descompresión estática opcional con una instalación local de UPX."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from src.tools.dfir_native import backend_path, bounded_command, forensic_tool, is_kali_command

MAX_UNPACKED_BYTES = 64 * 1024 * 1024


def find_upx() -> Path | None:
    # En Windows, aceptar solo binarios nativos y evitar la búsqueda en el directorio actual.
    executable = shutil.which("upx.exe" if sys.platform == "win32" else "upx")
    if executable:
        path = Path(executable)
        if path.is_absolute() and path.is_file() and path.parent != Path.cwd():
            return path.resolve()
    return None


def unpack_upx(data: bytes, *, progress=None) -> tuple[bytes | None, str]:
    """Analiza una copia temporal. El llamador decide si habilita el uso de UPX."""
    executable = find_upx()
    selected = (str(executable),) if executable else forensic_tool("upx", "upx-ucl", progress=progress)
    if not selected:
        return None, "UPX no está disponible en el entorno local o en Kali."
    try:
        with tempfile.TemporaryDirectory(prefix="sovereignsec-upx-") as directory:
            root = Path(directory)
            source, output = root / "input.bin", root / "output.bin"
            source.write_bytes(data)
            command, timeout = bounded_command(selected, 30)
            in_kali = is_kali_command(selected)
            source_arg = backend_path(selected, source) if in_kali else source.name
            output_arg = backend_path(selected, output) if in_kali else output.name
            result = subprocess.run(
                [*command, "-q", "-d", "-o", output_arg, source_arg],
                cwd=None if in_kali else root, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=timeout,
            )
            if result.returncode == 0 and output.is_file() and output.stat().st_size <= MAX_UNPACKED_BYTES:
                with output.open("rb") as stream:
                    decoded = stream.read(MAX_UNPACKED_BYTES + 1)
                if len(decoded) <= MAX_UNPACKED_BYTES and decoded.startswith(b"MZ"):
                    backend = "Kali" if in_kali else "local"
                    return decoded, f"Copia analítica obtenida mediante UPX · {backend}"
            if in_kali and result.returncode in {124, 137}:
                raise subprocess.TimeoutExpired(command, 30)
            return None, "UPX no produjo una copia PE utilizable dentro de los límites del análisis."
    except subprocess.TimeoutExpired:
        return None, "La descompresión con UPX superó los 30 segundos."
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, "No se pudo completar la descompresión con UPX."
