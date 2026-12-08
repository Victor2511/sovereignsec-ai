"""Pruebas de ejecución local, validación de argumentos y trazabilidad."""

import logging
import subprocess
from pathlib import Path

import pytest

from src.tools.sandbox_runner import CommandBlocked, CommandTimedOut, SandboxRunner


def test_runs_allowlisted_version_command(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="src.tools.sandbox_runner")
    result = SandboxRunner(tmp_path).run("python", ["--version"])

    assert result.returncode == 0
    assert result.stdout.startswith("Python 3.")
    assert "tool=python outcome=ok returncode=0" in caplog.text
    assert result.stdout.strip() not in caplog.text


def test_json_validation_stays_in_workspace_and_hides_content(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="src.tools.sandbox_runner")
    local_dir = tmp_path / "archivos locales"
    local_dir.mkdir()
    document = local_dir / "documento-privado.json"
    document.write_text('{"dato":"solo-para-prueba"}', encoding="utf-8")
    runner = SandboxRunner(tmp_path)

    valid = runner.run("json-validate", [str(document.relative_to(tmp_path))])
    assert valid.returncode == 0
    assert valid.stdout.strip() == "JSON válido"

    document.write_text('{"dato":"solo-para-prueba",}', encoding="utf-8")
    invalid = runner.run("json-validate", [str(document.relative_to(tmp_path))])
    assert invalid.returncode != 0
    assert invalid.stdout == ""
    assert "outcome=failed" in caplog.text
    assert "solo-para-prueba" not in caplog.text
    assert document.name not in caplog.text


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("herramienta-privada", []),
        ("python", ["--version", "extra"]),
        ("json-validate", ["archivo.json; extra"]),
        ("json-validate", ["archivo.json\nextra"]),
        ("json-validate", ["../outside.json"]),
        ("json-validate", [r"C:\outside.json"]),
        ("json-validate", ["/outside.json"]),
        ("json-validate", ["secreto.txt"]),
    ],
)
def test_blocked_requests_never_start_process(tmp_path, monkeypatch, caplog, tool, args):
    def unexpected_run(*args, **kwargs):
        pytest.fail("Una solicitud bloqueada no debe iniciar un proceso.")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    with pytest.raises(CommandBlocked):
        SandboxRunner(tmp_path).run(tool, args)
    assert "outcome=blocked" in caplog.text
    assert "herramienta-privada" not in caplog.text


def test_blocks_paths_resolved_outside_workspace(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    private = tmp_path / "outside.json"
    private.write_text("{}", encoding="utf-8")
    link = workspace / "link.json"
    try:
        link.symlink_to(private)
    except OSError:
        # Windows puede reservar la creación de enlaces a sesiones con privilegios.
        original_resolve = Path.resolve
        external_path = private.resolve()

        def resolve(path, *args, **kwargs):
            if path == link:
                return external_path
            return original_resolve(path, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", resolve)

    with pytest.raises(CommandBlocked):
        SandboxRunner(workspace).run("json-validate", ["link.json"])


def test_timeout_is_propagated_without_auditing_arguments_or_output(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("TEST_SECRET", "test-only-private-value")

    def simulate_timeout(argv, **kwargs):
        assert Path(argv[0]).is_absolute()
        assert kwargs["timeout"] == 2.5
        assert kwargs["shell"] is False
        assert kwargs["cwd"] == tmp_path
        assert "TEST_SECRET" not in kwargs["env"]
        raise subprocess.TimeoutExpired(argv, 2.5, output=b"test-only-private-value")

    monkeypatch.setattr(subprocess, "run", simulate_timeout)
    with pytest.raises(CommandTimedOut) as error:
        SandboxRunner(tmp_path, timeout=2.5).run("python", ["--version"])
    assert "outcome=timeout" in caplog.text
    assert "test-only-private-value" not in caplog.text + str(error.value)
