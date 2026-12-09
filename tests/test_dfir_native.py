"""Integración offline de Kali con el aprovisionamiento simulado."""

import subprocess
from pathlib import PureWindowsPath
from types import SimpleNamespace

import pytest

from src.agents.blue_team_case import answer_case
from src.tools import dfir_native
from src.tools.dfir_evidence import EvidenceBuilder


KALI = ("wsl.exe", "--distribution", "kali-linux", "--exec")


def test_missing_tool_is_installed_once_and_used_for_offline_capture(monkeypatch):
    installed, calls = set(), []
    monkeypatch.setattr(dfir_native, "load_environment", lambda: {"DFIR_WSL_AUTO_INSTALL": "1"})
    monkeypatch.setattr(dfir_native, "_kali", lambda: KALI)
    monkeypatch.setattr(dfir_native, "_tool", lambda name: dfir_native._wsl_tool(name))
    monkeypatch.setattr(dfir_native, "_apt_attempts", {})
    monkeypatch.setattr(dfir_native, "_apt_updated", None)
    monkeypatch.setattr(dfir_native, "_apt_update_failed", None)

    def run(argv, **kwargs):
        if "/usr/bin/which" in argv:
            name = argv[-1]
            if name not in installed:
                raise subprocess.CalledProcessError(1, argv)
            return SimpleNamespace(stdout=f"/usr/bin/{name}\n")
        calls.append(argv)
        assert argv[:4] == list(KALI)
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["shell"] is False and 120 <= kwargs["timeout"] <= 325
        assert "/usr/bin/sudo" in argv and "-n" in argv and "-S" not in argv
        if "install" in argv:
            assert argv[-1] in {"tshark", "binutils"}
            installed.add("strings" if argv[-1] == "binutils" else "tshark")
        return SimpleNamespace(returncode=0)

    def run_file(command, args, data, **kwargs):
        assert command == (*KALI, "/usr/bin/tshark")
        assert "-r" in args and "-i" not in args
        rows = [
            ["1", "7", "", "40", "GET", "/index.html", "", "", "", "", "", "", "", "Fixture UA",
             "", "", "", "", "100.0"],
            ["2", "8", "", "100", "", "", "", "", "", "fixture.aspx", "100", "", "", "",
             "", "9", "False", "", "101.0"],
            ["3", "8", "", "100", "", "", "", "", "", "", "", "100", "2", "",
             "", "9", "True", "0x00000000", "101.1"],
        ]
        return ("\n".join("\t".join(row) for row in rows) + "\n").encode()

    monkeypatch.setattr(dfir_native.subprocess, "run", run)
    monkeypatch.setattr(dfir_native, "_run_file", run_file)
    evidence = EvidenceBuilder("network", "fixture.pcap", b"fixture")
    dfir_native.inspect_tshark(b"fixture", 10, evidence)
    assert "Fixture UA" in answer_case((evidence.finish(),), "¿Qué User-Agent se observó?").text
    assert any(f.kind == "smb_ack" and f.value == "fixture.aspx" for f in evidence.finish().observations)
    assert dfir_native.forensic_tool("tshark")[-1] == "/usr/bin/tshark"
    assert dfir_native.forensic_tool("strings")[-1] == "/usr/bin/strings"
    assert [argv[-1] for argv in calls] == ["update", "tshark", "binutils"]


@pytest.mark.parametrize("apt_enabled", ["0", "1"])
def test_apt_failure_cools_down_and_unknown_tool_is_never_run(monkeypatch, apt_enabled):
    calls = []
    monkeypatch.setattr(dfir_native, "load_environment", lambda: {"DFIR_WSL_AUTO_INSTALL": apt_enabled})
    monkeypatch.setattr(dfir_native, "_kali", lambda: KALI)
    monkeypatch.setattr(dfir_native, "_tool", lambda _: ())
    monkeypatch.setattr(dfir_native, "_wsl_tool", lambda _: ())
    monkeypatch.setattr(dfir_native, "_apt_attempts", {})
    monkeypatch.setattr(dfir_native, "_apt_updated", None)
    monkeypatch.setattr(dfir_native, "_apt_update_failed", None)

    def run(launcher, argv, *, timeout):
        calls.append(argv[-1])
        return argv[-1] == "update"

    monkeypatch.setattr(dfir_native, "_run_apt", run)
    assert not dfir_native.forensic_tool("bash")
    assert not dfir_native.forensic_tool("vol", "volatility3", "vol3")
    assert not dfir_native.forensic_tool("volatility3")
    assert calls == (["update", "volatility3"] if apt_enabled == "1" else [])


def test_wsl_unc_is_decoded_only_for_the_selected_distribution():
    command = (*KALI, "/usr/bin/vol")
    path = PureWindowsPath(r"\\wsl.localhost\kali-linux\home\analyst\Case With Spaces\ram.mem")
    assert dfir_native.backend_path(command, path) == "/home/analyst/Case With Spaces/ram.mem"
    with pytest.raises(ValueError, match="otra distribución"):
        dfir_native.backend_path(command, PureWindowsPath(r"\\wsl$\Ubuntu\home\analyst\ram.mem"))


@pytest.mark.parametrize("command,environment", [
    (("C:/Tools/strings.exe",), dfir_native.LOCAL_BACKEND),
    ((*KALI, "/usr/bin/strings"), dfir_native.KALI_BACKEND),
])
def test_native_strings_returns_the_backend_that_extracted_offsets(monkeypatch, command, environment):
    monkeypatch.setattr(dfir_native, "forensic_tool", lambda *args, **kwargs: command)
    monkeypatch.setattr(dfir_native, "_run_file", lambda *args, **kwargs: b"10 AUTOIT.ERROR\n")
    result = dfir_native.native_strings(b"fixture")
    assert result.backend == environment and result.lines == ["10 AUTOIT.ERROR"]


def test_inventory_shows_both_backends_and_provisioning_without_installing(monkeypatch):
    monkeypatch.setattr(dfir_native, "_kali", lambda: KALI)
    monkeypatch.setattr(dfir_native, "load_environment", lambda: {"DFIR_WSL_AUTO_INSTALL": "1"})
    monkeypatch.setattr(dfir_native, "_tool", lambda name: ("C:/Tools/strings.exe",) if name == "strings" else ())
    monkeypatch.setattr(dfir_native, "_wsl_tool",
                        lambda name: (*KALI, "/usr/bin/strings") if name == "strings" else ())
    monkeypatch.setattr(dfir_native, "find_spec", lambda name: object() if name == "yara" else None)
    monkeypatch.setattr(dfir_native.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout=b'["yara"]'))
    inventory = dfir_native.tool_inventory()
    assert inventory["Distribución WSL"] == dfir_native.KALI_BACKEND
    assert inventory["DFIR_WSL_AUTO_INSTALL"].startswith("1 · habilitado")
    assert inventory["strings"] == inventory["Python · yara"] == f"Local + {dfir_native.KALI_BACKEND}"
    assert inventory["YARA CLI"] == "No disponible"
