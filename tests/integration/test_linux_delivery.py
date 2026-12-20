"""Contratos portables de arranque y resolución del OCR opcional."""

from pathlib import Path
from types import SimpleNamespace
import os
import subprocess
from unittest.mock import Mock

from src.services import ocr
from src.ui import red_team

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/linux.sh"


def test_launcher_checkout():
    source = SCRIPT.read_bytes()
    assert source.startswith(b"#!/usr/bin/env bash\n") and b"\r" not in source
    assert "*.sh text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf8")
    assert ".venv-linux/" in (ROOT / ".gitignore").read_text(encoding="utf8")


def test_tesseract_uses_path_for_shared_ui(tmp_path, monkeypatch):
    binary = tmp_path / "OCR local" / "tesseract"
    binary.parent.mkdir()
    binary.touch()
    backend = SimpleNamespace(pytesseract=SimpleNamespace())
    monkeypatch.delenv("TESSERACT_CMD", raising=False)
    monkeypatch.setattr(ocr.shutil, "which", lambda name: str(binary) if name == "tesseract" else None)
    monkeypatch.setattr(red_team, "pytesseract", backend)
    assert red_team._configure_tesseract() == str(binary)
    assert backend.pytesseract.tesseract_cmd == str(binary)


def test_missing_ocr_has_no_windows_fallback_on_posix(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TESSERACT_CMD", raising=False)
    monkeypatch.setattr(ocr.shutil, "which", lambda name: None)
    monkeypatch.setattr(ocr, "os", SimpleNamespace(name="posix", environ={}))
    paths = Mock()
    monkeypatch.setattr(ocr, "Path", paths)
    assert ocr.configure_tesseract(SimpleNamespace()) is None
    paths.assert_not_called()


if os.name == "posix":
    def test_linux_launcher_from_another_directory(tmp_path):
        env_dir = tmp_path / "entorno con espacios"
        env = dict(os.environ, SOVEREIGNSEC_LINUX_ENV=str(env_dir))

        def launch(*args):
            return subprocess.run(["bash", str(SCRIPT), *args], cwd=tmp_path, env=env, capture_output=True,
                                  text=True, encoding="utf8", timeout=15)

        assert launch("check").returncode == 1
        assert launch("setup", "--unknown").returncode == 2
        assert launch("ui", "--server.address", "0.0.0.0").returncode == 2
        python = env_dir / "bin/python"
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\npwd\nprintf "%s\\n" "$@"\n', encoding="utf8")
        python.chmod(0o700)
        result = launch("cli", "run", "--scope", "Acta de revisión")
        assert result.returncode == 0
        assert result.stdout.splitlines() == [str(ROOT), "-m", "src.main", "run", "--scope", "Acta de revisión"]
        assert "127.0.0.1" in launch("ui").stdout
