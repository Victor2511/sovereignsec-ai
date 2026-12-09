"""Casos sintéticos de red, memoria y muestras, sin ejecución de binarios."""

import io
import json
import struct
from hashlib import sha256
from pathlib import Path

import dpkt
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from src.agents.blue_team_case import add_case_evidence, answer_case, render_case_report
from src.main import main
from src.tools.capture_forensics import analyze_capture
from src.tools.memory_forensics import parse_volatility
from src.tools.memory_forensics import analyze_memory_dump, register_memory_dump
from src.tools.dfir_evidence import EvidenceBuilder, Observation
from src.tools.dfir_transfers import Transfers
from src.tools.pcap_ingestor import ForensicInputError
from src.tools.sample_forensics import analyze_sample


def _frame(transport, source=b"\x08\x08\x08\x08", destination=b"\x0a\x00\x00\x02"):
    proto = dpkt.ip.IP_PROTO_TCP if isinstance(transport, dpkt.tcp.TCP) else dpkt.ip.IP_PROTO_UDP
    packet = dpkt.ip.IP(src=source, dst=destination, p=proto, data=transport)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=packet))


def _pcap():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    share = r"\\Server01\Cases$".encode("utf-16-le")
    header = bytearray(64)
    header[:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<H", header, 12, 3)
    smb = bytes(header) + struct.pack("<HHHH", 9, 0, 72, len(share)) + share
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=41000, dport=445, data=len(smb).to_bytes(4, "big") + smb)), ts=100)
    request = (
        b"POST /Case/Upload.aspx?token=do-not-leak HTTP/1.1\r\n"
        b"Host: Lab.Example.test\r\nUser-Agent: LabCollector/2.7\r\n"
        b"Authorization: Basic c2VjcmV0\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\n"
        b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"CaseUpload.aspx\"\r\n\r\n"
        b"payload-never-exported\r\n"
    )
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=41001, dport=80, data=request)), ts=110)
    dns = dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name=name)
                           for name in ("Lab.Example.test", "Fixture.Example.onion", "download.windowsupdate.com")])
    writer.writepkt(_frame(dpkt.udp.UDP(sport=41002, dport=53, ulen=8 + len(dns), data=bytes(dns))), ts=120)
    sni = b"TLS.Example.test"
    names = struct.pack("!HBH", 3 + len(sni), 0, len(sni)) + sni
    extension = struct.pack("!HH", 0, len(names)) + names
    hello = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x00\x2f\x01\x00" + struct.pack("!H", len(extension)) + extension
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    tls = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=41003, dport=443, seq=100, flags=dpkt.tcp.TH_ACK, data=tls[:20])), ts=125)
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=41003, dport=443, seq=120, flags=dpkt.tcp.TH_ACK, data=tls[20:])), ts=126)
    for port in range(1000, 1010):
        writer.writepkt(_frame(dpkt.tcp.TCP(sport=41000, dport=port, flags=dpkt.tcp.TH_SYN)), ts=130 + port)
    return output.getvalue()


def _pe():
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14c, 1, 0, 0, 0, 224, 0x102)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<III", data, optional + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x2000, 0x200)
    struct.pack_into("<I", data, optional + 92, 16)
    section = optional + 224
    struct.pack_into("<8sIIIIIIHHI", data, section, b"UPX0", 512, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    blob = b"Lab.Example.test\x00SYNTHETIC_DFIR_MARKER\x00Global\\TestMutex"
    data[512:512 + len(blob)] = blob
    return bytes(data)


_RULE = b"""rule FixtureFamily {
    meta:
      family = "SyntheticFamily"
    strings:
      $a = "SYNTHETIC_DFIR_MARKER"
    condition:
      $a
}"""


def _memory(plugin, rows):
    return parse_volatility(json.dumps(rows).encode(), f"{plugin}.json", plugin)


def test_network_field_mode_preserves_literal_and_provenance():
    capture = analyze_capture(_pcap(), "soc.pcap")
    case = (capture,)
    unc = answer_case(case, "¿Qué ruta UNC se observó en el PCAP?")
    assert unc.text.splitlines()[0] == r"\\Server01\Cases$"
    assert "paquete 1" in unc.text and "Confirmado por evidencia" in unc.text
    agent = answer_case(case, "¿Qué User-Agent aparece en la captura?")
    assert agent.text.startswith("LabCollector/2.7\n")
    file = answer_case(case, "¿Qué archivo se subió?")
    assert "CaseUpload.aspx" in file.text and "sin verificar" in file.text
    sni = answer_case(case, "¿Cuál es el SNI?")
    assert sni.text.startswith("TLS.Example.test\n") and "paquetes 4–5" in sni.text
    scan = answer_case(case, "¿Qué IP hizo el barrido?")
    assert scan.text.startswith("8.8.8.8\nInferido por correlación")
    assert "10.0.0.2" in repr(capture)
    assert all(value not in repr(capture) for value in ("do-not-leak", "c2VjcmV0", "payload-never-exported"))
    assert "No observable" in answer_case(case, "¿Puerto de la reverse shell?").text


def test_ui_questions_distinguish_loaded_file_artifacts_and_sample_assessment():
    capture = analyze_capture(_pcap(), "capture.pcapng")
    sample = analyze_sample(_pe(), "updatenow.exe")
    case = (capture, sample)
    summary = answer_case(case, "Que encontraste en el capture.pcapng?", mode="field")
    assert "Hallazgos de capture.pcapng" in summary.text and "CaseUpload.aspx" in summary.text
    assert "updatenow.exe" not in summary.text
    report = answer_case(case, "Que encontraste en el capture.pcapng?", mode="report")
    assert report.mode == "report" and "updatenow.exe" not in report.text
    artifact = answer_case(case, "Encontraste una CaseUpload.apx en capture.pcapng?", mode="field")
    assert "Coincidencia cercana: CaseUpload.aspx" in artifact.text and "paquete" in artifact.text
    verdict = answer_case(case, "Es un malware updatenow.exe?", mode="field")
    assert "UPX" in verdict.text and "no confirma que sea malware" in verdict.text
    assert "no está incorporado" in answer_case(case, "Qué encontraste en otro.pcapng?").text


def test_spanish_compound_questions_route_before_the_named_artifact():
    source = EvidenceBuilder("network", "capture.pcapng", b"fixture")
    for kind, value, reference in (
        ("domain", "download.windowsupdate.com", "paquete 1, consulta DNS"),
        ("scan_source", "10.0.2.4", "paquete 74, 1002 puertos TCP SYN hacia 10.0.2.15"),
        ("unc_path", r"\\10.0.2.15\IPC$", "paquete 2629"),
        ("unc_path", r"\\10.0.2.15\Documents", "paquete 2678"),
        ("smb_filename", "information.txt", "paquete 2717"),
        ("smb_filename", "shell.aspx", "paquete 2783"),
        ("smb_ack", "shell.aspx", "paquete 3507, tcp.stream == 1079, SMB2 WRITE confirmado: 1015024 bytes"),
        ("http_path", "/Documents/shell.aspx", "paquete 3573, HTTP"),
        ("http_exchange", "/Documents/shell.aspx", "paquete 3573 → paquete 3583, HTTP GET / 200"),
        ("smb_filename", "later.txt", "paquete 3590"),
        ("callback_port", "4443", "paquete 3573, HTTP solicitó shell.aspx; paquetes 3585 (SYN) y 3588 (datos TCP), destino 10.0.2.4"),
    ):
        source.add(kind, value, reference)
    case = (source.finish(), analyze_sample(_pe(), "updatenow.exe"))
    port_question = "¿Qué puerto de escucha usó el atacante para el reverse shell tras solicitar shell.aspx?"
    port = answer_case(case, port_question).text
    assert port.startswith("4443\n") and all(term in port for term in ("3585", "3588", "10.0.2.4"))
    smb = answer_case(case, "¿Qué rutas UNC y qué archivos había en SMB2 antes de la solicitud HTTP hacia shell.aspx?").text
    assert all(term in smb for term in ("IPC$", "Documents", "information.txt", "shell.aspx", "3573"))
    assert "later.txt" not in smb
    transfer = answer_case(case, "¿Hubo transferencia o ejecución confirmada de shell.aspx en el PCAP?").text
    assert all(term in transfer for term in ("1015024 bytes", "tcp.stream == 1079", "GET /Documents/shell.aspx → 200",
                                             "no confirma la ejecución"))
    comparison = answer_case(case, "¿Qué tráfico es ruido normal de Windows frente a la actividad del atacante?").text
    assert all(term in comparison for term in ("download.windowsupdate.com", "Barrido", "IPC$", "4443"))
    packer = answer_case(case, "¿Qué packer se utilizó en updatenow.exe y qué evidencia de secciones y entropía lo respalda?").text
    assert packer.startswith("UPX") and "UPX0, entropía" in packer
    attribution = answer_case(case, "¿Cuál es el FQDN de C2 y a qué familia pertenece el payload final?").text
    assert "FQDN de C2:" in attribution and "Familia: sin atribución" in attribution

    from unittest.mock import Mock

    model = Mock()
    model.generate.return_value = '{"result":"se ejecutó"}'
    assert answer_case(case, port_question, llm=model).text == port
    prompt = model.generate.call_args.args[0]
    assert port_question in prompt and "3585" in prompt and "UPX" not in prompt
    assert model.generate.call_args.kwargs == {"sensitivity": "forensic"}


def test_memory_field_mode_and_followup():
    info = _memory("info", [{"Variable": "Kernel Base", "Value": "0xFFFFF800ABCD0000"}])
    tree = _memory("pstree", [{
        "PID": 4, "PPID": 0, "ImageFileName": "System", "__children": [
            {"PID": 340, "PPID": 4, "ImageFileName": "Worker.EXE", "Path": r"C:\ProgramData\Worker.EXE"},
        ],
    }])
    netscan = _memory("netscan", [{"PID": 340, "Owner": "Worker.EXE", "ForeignAddr": "8.8.8.8",
                                  "ForeignPort": 443, "LocalPort": 50800}])
    case = (info, tree, netscan)
    assert answer_case(case, "base del kernel").text.startswith("0xFFFFF800ABCD0000\n")
    initial = answer_case(case, "proceso PID 340")
    assert initial.text.startswith("Worker.EXE (PID 340)\n") and initial.focus_pid == "340"
    followup = answer_case(case, "¿Y su puerto remoto?", focus_pid=initial.focus_pid)
    assert followup.text.startswith("443\n") and "windows.netscan" in followup.text
    assert answer_case(case, "ruta de disco PID 340").text.startswith("C:\\ProgramData\\Worker.EXE\n")
    report = answer_case(case, "informe forense").text
    assert "### Memoria" in report and "0xFFFFF800ABCD0000" in report


def test_sample_field_mode_static_pe_and_local_yara():
    data = _pe()
    sample = analyze_sample(data, "sample.exe", rules_text=_RULE)
    case = (sample,)
    assert answer_case(case, "sha-256 de la muestra").text.startswith(sha256(data).hexdigest())
    assert answer_case(case, "packer del binario").text.startswith("UPX\nInferido por correlación")
    assert answer_case(case, "familia de malware").text.startswith("SyntheticFamily\nInferido por correlación")
    assert any(fact.kind == "pe_section" and "entropía" in fact.value for fact in sample.observations)
    assert "T1027.002" in answer_case(case, "", mode="report").text
    assert "No observable" in answer_case((analyze_sample(data, "plain.exe"),), "familia de malware").text
    with pytest.raises(ForensicInputError):
        analyze_sample(data, "sample.exe", rules_text=b'include "external.yar"')


def test_packed_sample_rechecks_derived_strings_and_yara(monkeypatch):
    packed = bytearray(_pe())
    packed[0x60:0x64] = b"UPX!"
    derived = (
        b"MZ\x00alpha.example.test\x00https://beta.example.test/a?token=secret\x00"
        b"HKLM\\Software\\Example\x00powershell.exe -NoProfile do-not-export\x00SYNTHETIC_DFIR_MARKER"
    )
    monkeypatch.setattr("src.tools.sample_forensics.native_strings", lambda data, **kwargs: None)
    monkeypatch.setattr("src.tools.sample_forensics.unpack_upx", lambda data: (derived, "Copia analítica disponible."))
    sample = analyze_sample(bytes(packed), "fixture.exe", rules_text=_RULE, native_upx=True)
    digest = sha256(derived).hexdigest()
    assert any(fact.kind == "unpacked_sha256" and fact.value == digest for fact in sample.observations)
    answer = answer_case((sample,), "¿Qué strings y cadenas de registro tiene fixture.exe?").text
    for value in ("alpha.example.test", "https://beta.example.test/a", r"HKLM\Software\Example", "powershell.exe -NoProfile", digest):
        assert value in answer
    assert "token=secret" not in answer and "do-not-export" not in answer
    assert "Copia descomprimida" in answer_case((sample,), "¿Qué familia de malware es?").text
    packer = answer_case((sample,), "¿Qué packer y evidencia se observó?").text
    assert "stub" in packer and "UPX!" in packer
    assert "windows.netscan" in answer_case((sample,), "¿Cuál es el FQDN de C2?").text


def test_field_prefers_pe_comparison_to_strings_and_tracks_both_files(monkeypatch):
    monkeypatch.setattr("src.tools.sample_forensics.native_strings", lambda data, **kwargs: None)
    original = _pe() + b"\x006.0.0.0\x00"
    derived = bytearray(_pe())
    struct.pack_into("<8s", derived, 0x98 + 224, b".text")
    struct.pack_into("<I", derived, 0x98 + 16, 0x1020)
    derived = bytes(derived)
    case = (analyze_sample(original, "updatenow.exe", unpacked_data=derived,
                           unpacked_filename="updatenow_unpacked.exe"),)
    text = answer_case(case, "¿Qué cambia en secciones, entropías y cadenas al desempacar con UPX "
                            "updatenow.exe frente a updatenow_unpacked.exe?", mode="field").text
    assert text.startswith("Comparación estática")
    for value in (sha256(original).hexdigest(), sha256(derived).hexdigest(), "updatenow_unpacked.exe",
                  "relación declarada", "UPX0, entropía", ".text, entropía", "0x1000", "0x1020", "pefile · Local"):
        assert value in text
    assert "6.0.0.0" not in text
    assert "6.0.0.0" in answer_case(case, "¿Qué cadenas viste en updatenow.exe al revisar la copia descomprimida?").text
    copy_only = answer_case(case, "¿Cuál es el entry point de updatenow_unpacked.exe?").text
    assert "0x1020" in copy_only and sha256(original).hexdigest() not in copy_only
    without_copy = (analyze_sample(original, "updatenow.exe"),)
    assert "Falta una copia" in answer_case(without_copy, "¿Qué cambia al desempacar updatenow.exe?").text


def test_field_marks_runtime_observations_and_actual_backends(monkeypatch):
    from src.tools.dfir_native import KALI_BACKEND, StringExtraction

    ascii_marker = b"AUTOIT.ERROR"
    wide_marker = "AUTOITWINGETTITLE".encode("utf-16-le")
    data = b"\x00" * 16 + ascii_marker + b"\x00\x00" + wide_marker + b"\x00\x00"
    monkeypatch.setattr("src.tools.sample_forensics.native_strings", lambda data, **kwargs:
                        StringExtraction(["10 AUTOIT.ERROR"], KALI_BACKEND))
    monkeypatch.setattr("src.tools.sample_forensics.yara", None)
    monkeypatch.setattr("src.tools.sample_forensics.yara_wsl", lambda *args, **kwargs: [("RuntimeFixture", None)])
    case = (analyze_sample(data, "fixture.bin", rules_text=_RULE),)
    markers = {fact.value: fact for fact in case[0].observations if fact.kind == "runtime_marker"}
    assert set(markers) == {"AUTOIT.ERROR", "AUTOITWINGETTITLE"}
    assert all(fact.certainty == "observed" for fact in markers.values())
    assert "offset 0x10" in markers["AUTOIT.ERROR"].reference and KALI_BACKEND in markers["AUTOIT.ERROR"].reference
    assert "offset 0x1e" in markers["AUTOITWINGETTITLE"].reference
    assert "Extractor Python · Local" in markers["AUTOITWINGETTITLE"].reference
    text = answer_case(case, "¿Qué cadenas observaste en fixture.bin?").text
    assert "AUTOIT.ERROR" in text and "AUTOITWINGETTITLE" in text and KALI_BACKEND in text
    runtime = answer_case(case, "¿Qué marcas de runtime observaste en fixture.bin?").text
    assert runtime.startswith("Marcas de runtime") and "offset 0x1e" in runtime

    monkeypatch.setattr("src.agents.blue_team_case.tool_inventory", lambda: {
        "WSL": KALI_BACKEND, "pefile": "Local", "strings": KALI_BACKEND, "DFIR_WSL_AUTO_INSTALL": "1 · habilitado",
    })
    combined = answer_case(case, "¿Qué herramientas y entornos están disponibles para fixture.bin? "
                                 "¿Qué muestra YARA sobre el FQDN de C2 y la familia?").text
    for value in ("Herramientas y entornos detectados", "DFIR_WSL_AUTO_INSTALL · 1", "pefile · Local",
                  f"YARA (yara-python) · {KALI_BACKEND}", "RuntimeFixture", "FQDN de C2: no observable",
                  "Familia: sin atribución verificable"):
        assert value in combined
    assert "Familia candidata: AutoIt" not in combined


def test_local_yara_records_successful_scan_without_matches():
    case = (analyze_sample(_pe(), "fixture.exe", rules_text=b"rule NeverMatches { condition: false }"),)
    text = answer_case(case, "¿Qué observó YARA en fixture.exe?").text
    assert "0 coincidencias registradas" in text and "YARA (yara-python) · Local" in text


def test_upx_adapter_uses_fixed_arguments_and_removes_temporary_copy(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from src.tools import upx_isolation

    executable = tmp_path / "upx.exe"
    executable.touch()
    monkeypatch.setattr(upx_isolation, "find_upx", lambda: executable)
    directories = []

    def run(argv, **kwargs):
        assert argv == [str(executable), "-q", "-d", "-o", "output.bin", "input.bin"]
        assert kwargs["shell"] is False and kwargs["timeout"] == 30
        root = kwargs["cwd"]
        directories.append(root)
        assert (root / "input.bin").read_bytes() == b"MZ-packed"
        (root / "output.bin").write_bytes(b"MZ-derived")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(upx_isolation.subprocess, "run", run)
    assert upx_isolation.unpack_upx(b"MZ-packed")[0] == b"MZ-derived"
    assert not directories[0].exists()


def test_sample_api_and_compound_verdict_use_only_observed_evidence():
    evidence = EvidenceBuilder("sample", "fixture.exe", _pe())
    evidence.add("packer", "UPX", "Sección UPX0", certainty="inferred")
    for name in ("VirtualAlloc", "VirtualProtect", "LoadLibraryA", "GetProcAddress",
                 "WNetUseConnectionW", "IcmpSendEcho"):
        evidence.add("pe_import", f"test.dll!{name}", "PE tabla de importaciones")
    case = (evidence.finish(),)
    answer = answer_case(case, "¿Qué APIs y capacidades aparecen en fixture.exe y por qué en el stub de UPX?").text
    assert answer.startswith("APIs observadas")
    for name in ("VirtualAlloc", "VirtualProtect", "LoadLibraryA", "GetProcAddress",
                 "WNetUseConnectionW", "IcmpSendEcho"):
        assert name in answer
    assert "stub" in answer
    assert "CreateProcessW" not in answer
    verdict = answer_case(case, "¿Se confirma que sea malware, cuál es su FQDN de C2 y a qué familia pertenece?").text
    assert verdict.startswith("Muestra empaquetada")
    for text in ("FQDN de C2", "Familia", "windows.netscan", "YARA"):
        assert text in verdict


def test_supplied_copy_and_reverse_exports_do_not_need_native_tools(monkeypatch, tmp_path, capsys):
    packed = _pe()[:0x60] + b"UPX!" + _pe()[0x64:]
    derived = b"\0" + b"extra.example.test\0Global\\TestMutex\0"
    digest = sha256(derived).hexdigest()
    export = json.dumps({
        "sha256": digest,
        "imports": [{"module": "example.dll", "name": "Inspect", "address": "0x401001"}],
        "functions": [{"name": "entry", "address": "0x401000"}],
        "xrefs": [{"from": "0x401000", "to": "0x401001"}],
        "strings": [{"file_offset": 1, "value": "extra.example.test"},
                    {"file_offset": 2, "value": "invented.example.test"}],
    }).encode()

    def unexpected(_data):
        pytest.fail("El análisis llamó a UPX sin autorización o teniendo copia aportada.")

    monkeypatch.setattr("src.tools.sample_forensics.unpack_upx", unexpected)
    monkeypatch.setattr("src.tools.sample_forensics.native_strings", lambda data, **kwargs: None)
    analyze_sample(packed, "fixture.exe")
    sample = analyze_sample(packed, "fixture.exe", unpacked_data=derived,
                            reverse_exports={"Ghidra": export, "IDA": export}, native_upx=True)
    rows = sample.observations
    assert any(fact.kind == "unpacked_sha256" and "relación declarada" in fact.reference for fact in rows)
    assert {fact.value for fact in rows if fact.kind == "reverse_export"} == {"Ghidra", "IDA"}
    assert any(fact.kind == "re_xref" and digest in fact.reference for fact in rows)
    assert all("invented.example.test" not in fact.value for fact in rows)
    answer = answer_case((sample,), "¿Qué cadenas relevantes y mutexes se encontraron?").text
    assert "extra.example.test" in answer and "offset 0x1" in answer
    assert r"Global\TestMutex" in answer and digest in answer
    with pytest.raises(ForensicInputError, match="SHA-256"):
        analyze_sample(packed, "fixture.exe", reverse_exports={"IDA": export})
    original_path, copy_path, export_path = (tmp_path / name for name in ("fixture.exe", "copy.bin", "export.json"))
    for path, contents in ((original_path, packed), (copy_path, derived), (export_path, export)):
        path.write_bytes(contents)
    assert main(["dfir", "--sample", str(original_path), "--unpacked-sample", str(copy_path), "--ghidra-export",
                 str(export_path), "--question", "¿Qué referencias cruzadas aporta Ghidra?"]) == 0
    assert "0x401000 → 0x401001" in capsys.readouterr().out


def test_cross_source_report_and_cli(tmp_path, capsys):
    capture = analyze_capture(_pcap(), "soc.pcap")
    sample = analyze_sample(_pe(), "sample.exe", rules_text=_RULE)
    memory = _memory("netscan", [{"PID": 340, "ForeignAddr": "8.8.8.8", "ForeignPort": 443}])
    case = add_case_evidence((capture, sample), memory)
    report = answer_case(case, "reporte completo").text
    assert report.count("\n## ") == 7
    for expected in ("MITRE ATT&CK", "Cyber Kill Chain", "Diamond Model", "Pyramid of Pain",
                     "lab.example.test", "T1046", "T1027.002", "SHA256", "Inferido por correlación",
                     "Sigma para eventos normalizados", "dns.query;", "fixture.example.onion",
                     "1970-01-01T00:01:40+00:00"):
        assert expected in report
    assert "download.windowsupdate.com" in report
    assert 'query="download.windowsupdate.com"' not in report
    target = tmp_path / "capture.pcap"
    target.write_bytes(_pcap())
    assert main(["dfir", "--pcap", str(target), "--question", "ruta UNC"]) == 0
    assert capsys.readouterr().out.startswith(r"\\Server01\Cases$")


def test_streamlit_case_chat_retains_focus_and_can_clear():
    path = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"
    app = AppTest.from_file(str(path), default_timeout=20).run()
    app.session_state["dfir_sources"] = (
        _memory("netscan", [{"Owner": "Worker.EXE", "PID": 340, "ForeignPort": 443}]),
    )
    app.chat_input(key="dfir_question").set_value("proceso PID 340").run()
    app.chat_input(key="dfir_question").set_value("¿Y su puerto remoto?").run()
    assert not app.exception
    assert app.session_state["dfir_history"][-1][1].text.startswith("443\n")
    app.button(key="dfir_clear").click().run()
    assert "dfir_sources" not in app.session_state


@pytest.mark.parametrize("sources", [("network",), ("sample",), ("memory",), ("network", "sample", "memory")])
def test_streamlit_active_case_report_download_and_preview(sources, monkeypatch):
    names = {"network": "capture.pcapng", "sample": "sample.exe", "memory": "dump.mem"}
    case = []
    for source in sources:
        evidence = EvidenceBuilder(source, names[source], source.encode())
        evidence.add("domain", "lab.example.test", "observación sintética")
        case.append(evidence.finish())
    case = tuple(case)
    report = render_case_report(case)
    downloads = {}
    download_button = st.download_button

    def record_download(label, data, file_name, mime, *, key=None):
        downloads[key] = (label, data, file_name, mime)
        return download_button(label, data, file_name, mime, key=key)

    monkeypatch.setattr(st, "download_button", record_download)
    path = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"
    app = AppTest.from_file(str(path), default_timeout=20).run()
    assert "dfir_active_report" not in downloads

    app.session_state["dfir_sources"] = case
    app.selectbox(key="dfir_mode").set_value("field").run()
    assert not app.exception
    assert downloads["dfir_active_report"] == ("Descargar informe forense", report, "informe-blue-team.md", "text/markdown")
    assert not any(item.value == report for item in app.markdown)
    assert "dfir_history" not in app.session_state

    app.selectbox(key="dfir_mode").set_value("report").run()
    assert any(item.value.strip() == report.strip() for item in app.markdown)
    assert app.session_state["dfir_sources"] == case
    assert "dfir_history" not in app.session_state

    app.chat_input(key="dfir_question").set_value("Informe forense").run()
    assert not app.exception
    assert downloads["dfir_report_0"][1] == app.session_state["dfir_history"][-1][1].text == report
    assert app.session_state["dfir_sources"] == case


def test_shell_questions_use_tcp_evidence_without_returning_payload():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    client, server = b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08"
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=52000, dport=8443, flags=dpkt.tcp.TH_SYN),
                           client, server), ts=10)
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=52000, dport=8443, flags=dpkt.tcp.TH_ACK,
                                      data=b"Microsoft Windows [Version 10.0.19045]\r\nprivate-data"),
                           client, server), ts=11)
    case = (analyze_capture(output.getvalue(), "shell-test.pcap"),)
    assert "indicio" in answer_case(case, "¿Encontraste algún indicio de shell?").text.lower()
    answer = answer_case(case, "Which listening port was used for the reverse shell?")
    assert answer.text.startswith("8443\nInferido")
    assert "paquete 1 (SYN) y 2" in answer.text and "private-data" not in repr(case)


def test_memory_dump_uses_offline_allowlisted_plugins(tmp_path, monkeypatch):
    path = tmp_path / "image.mem"
    path.write_bytes(b"fixture")
    from types import SimpleNamespace
    called = []

    def run(argv, **kwargs):
        called.append(argv[-1])
        assert "--offline" in argv and kwargs["shell"] is False and kwargs["timeout"] == 60
        assert argv[-1] in {"windows.info.Info", "windows.pstree.PsTree",
                            "windows.netscan.NetScan", "windows.svcscan.SvcScan"}
        if argv[-1] == "windows.info.Info":
            kwargs["stdout"].write(b'[{"Variable":"Kernel Base","Value":"0xdeadbeef"}]')
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr("src.tools.memory_forensics.subprocess.run", run)
    image = analyze_memory_dump(path, cache_dir=tmp_path / "cache")
    assert image.disk_backed and answer_case((image,), "kernel base").text.startswith("0xdeadbeef")
    assert "símbolos locales" in answer_case((image,), "PID").text
    cached = analyze_memory_dump(path, plugins=("info",), cache_dir=tmp_path / "cache")
    assert called.count("windows.info.Info") == 1
    assert "caché local" in cached.limitations[0]


def test_raw_memory_root_and_text_exports(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    image = tmp_path / "outside.mem"
    image.write_bytes(b"dump")
    with pytest.raises(ForensicInputError, match="carpeta"):
        register_memory_dump(image, root=allowed)
    result = parse_volatility(r"Offset\tName".replace("\\t", "\t").encode()
                              + b"\n0x4200\tC:\\Data\\Service.exe\n", "filescan.txt", "filescan")
    assert any(fact.value == r"C:\Data\Service.exe" for fact in result.observations)


def test_smb_payload_is_fingerprinted_and_ack_requires_matching_message():
    evidence = EvidenceBuilder("network", "sample.pcap", b"fixture")
    transfers = Transfers()
    tag = bytes(range(16))

    def msg(command, mid, size, flags=0):
        data = bytearray(size)
        data[:4] = b"\xfeSMB"
        struct.pack_into("<H", data, 12, command)
        struct.pack_into("<I", data, 16, flags)
        struct.pack_into("<Q", data, 24, mid)
        return data

    def send(data, frame):
        transfers.smb(len(data).to_bytes(4, "big") + data, "connection", f"paquete {frame}", None, evidence)

    name = "Case.aspx".encode("utf-16-le")
    create = msg(5, 11, 120)
    struct.pack_into("<HH", create, 108, 120, len(name))
    send(create + name, 1)
    response = msg(5, 11, 144, flags=1)
    response[128:144] = tag
    send(response, 2)
    body = b'<%@ Page Language="C#" %>\r\nmetadata-only-test'
    write = msg(9, 12, 112)
    struct.pack_into("<HIQ", write, 66, 112, len(body), 0)
    write[80:96] = tag
    send(write + body, 3)
    ack = msg(9, 12, 80, flags=1)
    struct.pack_into("<I", ack, 68, len(body))
    send(ack, 4)
    result = answer_case((evidence.finish(),), "¿Tiene contenido Case.aspx?").text
    assert "Sí, hay bytes" in result and "confirmó la escritura" in result
    assert sha256(body).hexdigest() in result and "metadata-only-test" not in result


def test_streamlit_registers_local_dump_and_runs_only_requested_plugin(tmp_path, monkeypatch):
    image = tmp_path / "fixture.mem"
    image.write_bytes(b"fixture")
    monkeypatch.setenv("DFIR_LOCAL_ROOT", str(tmp_path))
    calls = []

    def analyze(dump, *, plugins, **kwargs):
        calls.append(plugins)
        return dump.evidence((Observation("kernel_base", "0xabc", "windows.info, fila 1"),))

    monkeypatch.setattr("src.ui.dfir.analyze_memory_dump", analyze)
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py", default_timeout=20).run()
    app.text_input(key="dfir_dump_path_0").set_value(str(image))
    next(button for button in app.button if button.label == "Incorporar archivos").click().run()
    assert not app.exception and app.session_state["dfir_disk"].path == image
    app.selectbox(key="dfir_mode").set_value("report").run()
    assert any("fixture.mem" in item.value for item in app.markdown)
    assert not calls
    app.selectbox(key="dfir_mode").set_value("field").run()
    app.chat_input(key="dfir_question").set_value("base del kernel").run()
    assert not app.exception and calls == [("info",)]
    assert app.session_state["dfir_history"][-1][1].text.startswith("0xabc")
