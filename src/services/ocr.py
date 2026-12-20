"""Extracción local opcional para adjuntos de Aegis y AI Safety."""

from io import BytesIO
import os
from pathlib import Path
import shutil


def configure_tesseract(pytesseract_mod) -> str | None:
    """Prioriza TESSERACT_CMD y PATH. Las rutas de Program Files solo se usan en Windows."""
    if pytesseract_mod is None:
        return None

    candidates: list[Path] = []
    env_cmd = os.environ.get("TESSERACT_CMD", "").strip()
    if env_cmd:
        candidates.append(Path(env_cmd))

    which_cmd = shutil.which("tesseract")
    if which_cmd:
        candidates.append(Path(which_cmd))

    if os.name == "nt":
        for key, default in (("ProgramFiles", r"C:\Program Files"), ("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            candidates.append(Path(os.environ.get(key) or default) / "Tesseract-OCR" / "tesseract.exe")

    for candidate in candidates:
        if candidate.is_file():
            pytesseract_mod.pytesseract.tesseract_cmd = str(candidate)
            return str(candidate)
    return None


def ocr_image_bytes(image_bytes: bytes) -> str:
    """Extrae texto por OCR desde bytes de imagen usando Pillow + pytesseract si están disponibles."""
    try:
        from PIL import Image, ImageOps
        import pytesseract
    except ImportError:
        return ""

    if not configure_tesseract(pytesseract):
        return ""

    try:
        img = Image.open(BytesIO(image_bytes))
        gray = ImageOps.grayscale(img)
    except Exception:
        return ""

    for lang in ("spa+eng", "eng", None):
        try:
            text = (
                pytesseract.image_to_string(gray, lang=lang).strip()
                if lang
                else pytesseract.image_to_string(gray).strip()
            )
            if text:
                return text
        except Exception:
            continue
    return ""
