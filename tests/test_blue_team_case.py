"""Casos sintéticos de red, memoria y muestras, sin ejecución de binarios."""

import io
import base64
import json
import struct
import subprocess
import zlib
from email.message import EmailMessage
from hashlib import sha256
from pathlib import Path

import dpkt
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from src.agents.blue_team_case import add_case_evidence, answer_case, memory_plugins_for_question, render_case_report
from src.main import main
from src.tools.capture_forensics import analyze_capture
from src.tools.memory_forensics import parse_volatility
from src.tools.memory_forensics import analyze_memory_dump, correlate_memory_domains, register_memory_dump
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


def test_encrypted_email_and_compressed_sample_artifacts_populate_fields_and_report(monkeypatch, tmp_path):
    from pyzipper import AESZipFile, WZ_AES

    monkeypatch.setattr("src.tools.sample_forensics.native_strings", lambda *args, **kwargs: None)
    payload = _pe() + (
        b'\0schtasks /Create /TN "FixtureJob"\0fixture-driver.sys\0'
        b'Disable your anti-virus software\0username=fixtureuser\0secondary.dat\0'
        + "\0secondaccount\0".encode("utf-16-le")
    )
    attachment = _pe() + b"\0\0\0\0" + zlib.compress(payload)
    message = EmailMessage()
    message["From"] = "Example <analyst@sender.example.test>"
    message["Subject"] = "Review"
    message.set_content("Investigate the attachment.")
    message.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="review.pdf.exe")
    zipped = io.BytesIO()
    with AESZipFile(zipped, "w", encryption=WZ_AES) as archive:
        archive.setpassword(b"test-password")
        archive.writestr("message.eml", message.as_bytes())
    digest = sha256(payload).hexdigest()
    locked = analyze_sample(zipped.getvalue(), "evidence.zip", zip_password="wrong")
    assert any("contraseña" in note for note in locked.limitations)
    assert not any(f.kind == "mail_sender" for f in locked.observations)
    intel = json.dumps([
        {"hash": digest, "source": "https://cti.example.test/report", "family": "FixtureFamily",
         "actor": "FixtureActor", "first_written": "secondary.dat"},
        {"hash": digest, "source": "https://cti.example.test/report", "account": "secondaccount"},
        {"hash": digest, "source": "https://cti.example.test/report", "account": "missing_account"},
        {"hash": "a" * 64, "source": "https://cti.example.test/other", "family": "UnrelatedFamily"},
    ]).encode()
    catalog = tmp_path / "intel.json"
    catalog.write_bytes(intel)
    monkeypatch.setattr("src.tools.sample_intelligence._CATALOG", catalog)
    sample = analyze_sample(zipped.getvalue(), "evidence.zip", zip_password="test-password")
    case = (sample,)
    expected = (
        ("¿Cuál fue el remitente?", "analyst@sender.example.test"),
        ("¿Qué familia de malware se encontró?", "FixtureFamily"),
        ("¿Qué actor fue identificado?", "FixtureActor"),
        ("¿Qué tareas programadas se identificaron y cuál es la sub-técnica MITRE?", "T1053.005"),
        ("¿Qué controlador se identifica?", "fixture-driver.sys"),
        ("¿Qué mensaje aparece en la consola?", "Disable your anti-virus software"),
        ("¿Cuál es el nombre de usuario incrustado?", "fixtureuser"),
        ("¿Qué archivos fueron dropped?", "secondary.dat"),
        ("¿Qué técnica MITRE describe la corrupción del firmware?", "T1495"),
        ("¿Qué sub-técnica MITRE describe los protocolos web de C2?", "T1071.001"),
    )
    for question, value in expected:
        assert value in answer_case(case, question, mode="field").text, question
    assert "literal utf-16-le cotejado en offset" in answer_case(case, "¿Qué username se observó?").text
    assert "analyst@sender.example.test" in answer_case(case, "¿Cuál fue el remitente?", llm=object()).text
    report = render_case_report(case)
    assert all(value in report for value in (digest, "FixtureJob", "review.pdf.exe", "T1053.005", "4698", "YARA"))
    assert "UnrelatedFamily" not in report
    assert "missing_account" not in report
    assert "test-password" not in report
    mail_only = (analyze_sample(message.as_bytes(), "message.eml"),)
    for question in (
        "¿Cuál es el nombre del primer archivo arrojado por el ransomware?",
        "Tras la ejecución, el ransomware soltó un archivo en el sistema comprometido para iniciar su carga útil. "
        "Identificar este archivo es esencial para comprender su proceso de infección. "
        "¿Cuál es el nombre del primer archivo arrojado por el ransomware?",
        "¿Qué archivo soltó primero el ransomware?",
    ):
        answer = answer_case(mail_only, question).text
        assert answer.startswith("secondary.dat · Primera escritura documentada externamente"), answer
    assert "FixtureActor" in answer_case(mail_only, "¿Qué actor fue identificado?").text
    assert "Tareas con nombre fijo: FixtureJob" in answer_case(mail_only, "¿Qué tareas se encontraron?").text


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


def test_openwire_case_fields_and_report_from_passive_capture(monkeypatch):
    monkeypatch.setattr("src.tools.capture_forensics.inspect_tshark", lambda *args, **kwargs: None)
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    host, peer, download = (bytes(ip) for ip in ((10, 0, 0, 7), (192, 0, 2, 14), (198, 51, 100, 27)))

    def send(source, destination, sport, dport, data=b"", *, syn=False):
        packet = dpkt.tcp.TCP(sport=sport, dport=dport, data=data,
                              flags=dpkt.tcp.TH_SYN if syn else dpkt.tcp.TH_ACK)
        writer.writepkt(_frame(packet, source, destination))

    def reply(source, sport, dport, data):
        send(source, host, sport, dport,
             b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)

    send(peer, host, 40100, 61616, syn=True)
    send(host, peer, 61616, 40100, b"\0\0\0\r\x01ActiveMQ\0\0\0\x0c")
    send(peer, host, 40100, 61616, b"org.springframework.context.support.ClassPathXmlApplicationContext")
    send(host, peer, 42000, 8000, b"GET /file.xml HTTP/1.1\r\n\r\n")
    reply(peer, 8000, 42000, b'<beans><bean class="java.lang.ProcessBuilder"/></beans>')
    send(host, download, 43000, 80, b"GET /fixture-bin HTTP/1.1\r\n\r\n")
    reply(download, 80, 43000, b"\x7fELF\x02\x01" + bytes(58))
    send(host, peer, 44000, 443, syn=True)
    send(host, peer, 44000, 443, b"client bytes")
    send(peer, host, 443, 44000, b"server bytes")

    case = (analyze_capture(output.getvalue(), "fixture.pcap"),)
    questions = {
        "What is the IP of the C2 server?": "192.0.2.14",
        "What is the port number of the service the adversary exploited?": "61616",
        "What is the name of the service found to be vulnerable?": "Apache ActiveMQ",
        "What is the IP of the second C2 server?": "198.51.100.27",
        "What is the name of the reverse shell executable dropped on the server?": "fixture-bin",
        "What Java class was invoked by the XML file?": "java.lang.ProcessBuilder",
        "What is the CVE?": "CVE-2023-46604",
        "Which Java class and method received the Throwable validation?": "BaseDataStreamMarshaller.createThrowable",
        "¿Cuál fue el puerto explotado?": "61616",
    }
    for question, expected in questions.items():
        assert answer_case(case, question).text.startswith(expected + "\n")
    assert "C2 queda sin confirmar" in answer_case(case, "IP del segundo C2").text
    report = render_case_report(case)
    assert "Servicios, transferencias y actividad de red" in report
    assert "escritura local no verificada" in report and "paquete 8 (SYN saliente" in report


def test_network_evidence_is_available_without_openwire_or_challenge_name(monkeypatch):
    monkeypatch.setattr("src.tools.capture_forensics.inspect_tshark", lambda *args, **kwargs: None)
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    client, server = bytes((10, 0, 0, 7)), bytes((192, 0, 2, 32))

    def send(source, destination, sport, dport, data=b"", *, syn=False):
        writer.writepkt(_frame(dpkt.tcp.TCP(sport=sport, dport=dport, data=data,
                               flags=dpkt.tcp.TH_SYN if syn else dpkt.tcp.TH_ACK), source, destination))

    def artifact(port, path, body):
        send(client, server, port, 8080, b"GET " + path + b" HTTP/1.1\r\n\r\n")
        send(server, client, 8080, port,
             b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)

    send(client, server, 40000, 2222, syn=True)
    send(server, client, 2222, 40000, b"SSH-2.0-fixture\r\n")
    artifact(40001, b"/settings.xml", b'<bean class="internal.example.Worker"/>')
    artifact(40002, b"/utility.exe", _pe())
    send(client, server, 40003, 4443, syn=True)
    send(client, server, 40003, 4443, b"outbound")
    send(server, client, 4443, 40003, b"inbound")

    case = (analyze_capture(output.getvalue(), "incident.pcap"),)
    assert answer_case(case, "¿Cuál es el nombre del servicio identificado?").text.startswith("SSH\n")
    assert answer_case(case, "¿Qué clase Java aparece en el XML?").text.startswith("internal.example.Worker\n")
    assert answer_case(case, "¿Cuál es el nombre del ejecutable descargado?").text.startswith("utility.exe\n")
    assert answer_case(case, "¿Cuál es la IP del servidor de descarga?").text.startswith("192.0.2.32\n")
    assert not any(fact.kind in {"network_cve", "network_c2_candidate"} for fact in case[0].observations)
    assert any(fact.kind == "network_followup_peer" and "4443" in fact.reference for fact in case[0].observations)
    assert "La relación es temporal" in render_case_report(case)


def test_pcap_only_resolves_url_ip_and_script_questions():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    request = b"GET /stage.vbs?token=do-not-leak HTTP/1.1\r\nHost: lab.example.test\r\nUser-Agent: FixtureAgent\r\n\r\n"
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=42500, dport=80, data=request)), ts=100)
    case = (analyze_capture(output.getvalue(), "fixture.pcap"),)
    url = answer_case(case, "¿Cuál fue la URL desde la que se descargó el malware en fixture.pcap?").text
    assert "http://lab.example.test/stage.vbs" in url and "do-not-leak" not in url
    ip = answer_case(case, "¿Qué IP estaba asociada a esa URL del malware en fixture.pcap?").text
    assert ip.startswith("Direcciones IP observadas") and "10.0.0.2 · destino de /stage.vbs" in ip
    payload = answer_case(case, "¿Qué payloads o scripts se observaron y cuál es el SHA-256?").text
    assert "/stage.vbs" in payload and "SHA-256 del archivo completo" in payload
    assert case[0].sha256 not in payload
    stamp = answer_case(case, "¿Cuál es el compile timestamp de la cabecera PE?").text
    assert "TimeDateStamp" in stamp and "/stage.vbs" in stamp and "FixtureAgent" not in stamp
    missing_tool = answer_case(case, "¿Qué LOLBin ejecutó el script stage.vbs?").text
    assert "Inspecciona el script" in missing_tool and "/stage.vbs" in missing_tool
    dropped = answer_case(case, "¿Qué archivos dropped dejó el script stage.vbs?").text
    assert "/stage.vbs" in dropped and "no confirma una escritura" in dropped
    transfer = EvidenceBuilder("network", "writes.pcap", b"fixture")
    transfer.add("smb_ack", "result.txt", "paquete 10, SMB2 WRITE confirmado")
    dropped = answer_case((*case, transfer.finish()), "¿Qué archivos dropped se observaron?").text
    assert "result.txt" in dropped and "paquete 10" in dropped


@pytest.mark.parametrize("encoding", [
    "base64", "hex", "embedded", "reverse_base64", "reverse_hex_chars", "reverse_hex_pairs", "delimited_hex",
])
def test_http_capture_reassembles_and_inspects_payload_without_export(encoding):
    binary = bytearray(_pe())
    struct.pack_into("<I", binary, 0x88, 1704067200)
    binary = bytes(binary)
    full_path = rb"C:\Windows\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe"
    script = b'C:\\Windows\\System32\\mshta.exe\r\nSaveToFile("C:\\Temp\\report.dat")\r\n'
    encoded = {
        "base64": base64.b64encode(binary),
        "hex": binary.hex().encode(),
        "embedded": binary,
        "reverse_base64": base64.b64encode(binary)[::-1],
        "reverse_hex_chars": binary.hex().encode()[::-1],
        "reverse_hex_pairs": binary[::-1].hex().encode(),
        "delimited_hex": b"_".join(f"{byte:02X}".encode() for byte in binary),
    }[encoding]
    if encoding.startswith("reverse"):
        path_literal = (b'"' + full_path[::-1] + b'"[::-1]' if encoding == "reverse_hex_chars"
                        else b'"' + full_path[:-15] + b'" + "' + full_path[-15:] + b'"')
        script = b'cmd.exe\r\n' + path_literal + b'\r\nSaveToFile("C:\\Temp\\report.dat")\r\n'
        encoded = b'" + "'.join(encoded[offset:offset + 173] for offset in range(0, len(encoded), 173))
    elif encoding == "delimited_hex":
        encoded = b"\r\n\t512\r\n".join(encoded[offset:offset + 94] for offset in range(0, len(encoded), 94))
        full_path = rb"C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe"
        script = (b"cmd.exe\r\n"
                  rb"$NA = 'C:\W#######indow############s\Mi####cr'-replace '#',''" b"\r\n"
                  rb"$NB = $NA + 'osof#####t.NET\Fra###mework\v4.0.303###19\R##egSvc#####s.exe'-replace '#',''" b"\r\n"
                  rb'SaveToFile("C:\Temp\report.dat")' b"\r\n")
    body = script + b'\n"' + encoded + b'"'
    if encoding == "hex":
        response = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + f"{len(body):x}".encode() + b"\r\n" + body + b"\r\n0\r\n\r\n")
    else:
        header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
        response = header + body
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    client, server = b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08"
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=42500, dport=80, data=b"GET /xlm.txt HTTP/1.1\r\nHost: lab.test\r\n\r\n"),
                           client, server), ts=100)
    for index, start in enumerate(range(0, len(response), 512)):
        writer.writepkt(_frame(dpkt.tcp.TCP(sport=80, dport=42500, seq=500 + start, flags=dpkt.tcp.TH_ACK,
                                           data=response[start:start + 512]), server, client), ts=101 + index)
    item = analyze_capture(output.getvalue(), "fixture.pcap")
    case = (item,)
    digest = answer_case(case, "¿Cuál es el SHA-256 del ejecutable secundario en fixture.pcap?").text
    assert sha256(binary).hexdigest() in digest and sha256(body).hexdigest() in digest
    assert "flujo TCP local" in digest and "paquetes 2–" in digest and "/xlm.txt" in digest
    timestamp = answer_case(case, "¿Cuál es el compile timestamp de la cabecera PE?").text
    assert "2024-01-01 00:00 UTC" in timestamp
    lolbin = answer_case(case, "¿Cuál es la ruta completa del LOLBin?").text
    expected_path = full_path.decode() if encoding.startswith("reverse") or encoding == "delimited_hex" else r"C:\Windows\System32\mshta.exe"
    assert lolbin.splitlines()[1].startswith(f"- {expected_path}")
    if encoding.startswith("reverse"):
        assert "invertido" in digest and "concatenación de literales" in digest
    if encoding == "delimited_hex":
        assert "hexadecimal delimitado" in digest and "-replace literal de PowerShell" in lolbin
    assert r"C:\Temp\report.dat" in answer_case(case, "¿Qué archivos dropped aparecieron?").text
    assert script.decode().strip() not in repr(item)


def test_pcap_only_http_artifacts_populate_report_and_detection():
    binary = _pe()
    pe_hash = sha256(binary).hexdigest()
    body_hash = sha256(b"fixture HTTP body").hexdigest()
    evidence = EvidenceBuilder("network", "fixture.pcap", b"capture")
    scope = (f"paquete 10 → paquetes 11–15, flujo TCP local 0, trama final 15, HTTP GET / 200: "
             f"1800 bytes capturados · SHA-256 {body_hash}")
    evidence.add("http_body_review", "/mdm.jpg", scope)
    evidence.add("http_exchange", "/xlm.txt", scope.replace("paquete 10", "paquete 8"))
    evidence.add("http_host", "madmrx.duckdns.org", "paquete 10, HTTP")
    evidence.add("http_peer", "45.126.209.4", "paquete 10, HTTP")
    evidence.add("http_host", "unrelated.example.test", "paquete 100, HTTP")
    evidence.add("http_peer", "8.8.8.8", "paquete 100, HTTP")
    evidence.add("http_header_exchange", "/mdm.jpg", "TShark trama 15, tcp.stream == 1, solicitud 10, HTTP 200")
    ref = f"/mdm.jpg · {scope} · hexadecimal delimitado · 1024 bytes"
    evidence.add("http_pe_sha256", pe_hash, ref)
    evidence.add("http_pe_timestamp", "2024-01-01 00:00 UTC", ref)
    evidence.add("http_lolbin", r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe", ref)
    evidence.add("http_lolbin", "powershell.exe", ref)
    for extension in ("ps1", "bat", "vbs"):
        evidence.add("http_drop_candidate", rf"C:\Users\Public\Conted.{extension}", ref, certainty="inferred")
    report = render_case_report((evidence.finish(),))
    executive = report.split("## 2.", 1)[0]
    assert all(value in executive for value in ("Artefactos y cargas extraídas de red", pe_hash, body_hash,
                                                "1024 bytes", "2024-01-01 00:00 UTC", "tcp.stream == 1",
                                                "paquetes 11–15", "RegSvcs.exe", "Conted.ps1", "Observado", "Inferido"))
    framework = report.split("## 4.", 1)[1].split("## 5.", 1)[0]
    hashes = next(line for line in framework.splitlines() if line.startswith("- Hashes ·"))
    assert pe_hash in hashes and body_hash in hashes
    assert all(value in framework for value in ("T1105", "T1059.001", "T1218.009", "Delivery", "/xlm.txt", "/mdm.jpg",
                                                "RegSvcs.exe", "Conted.ps1", "Conted.bat", "Conted.vbs"))
    infrastructure = next(line for line in framework.splitlines() if line.startswith("- Infrastructure"))
    assert "45.126.209.4" in infrastructure and "madmrx.duckdns.org" in infrastructure and "8.8.8.8" not in infrastructure
    detections = report.split("## 5.", 1)[1].split("## 6.", 1)[0]
    assert f'hash.sha256(0, filesize) == "{pe_hash}"' in detections
    assert all(value in detections for value in ('EventCode=1 (', 'EventCode=11 (', 'EventCode=3 (', 'EventCode=22 (',
                                                 '*conted.ps1', '*conted.bat', '*conted.vbs', '*regsvcs.exe',
                                                 'DestinationIp="45.126.209.4"', 'QueryName="madmrx.duckdns.org"',
                                                 'TargetFilename|endswith', 'Image|endswith'))
    assert r"\users\public\conted.ps1" in detections


def test_http_truncated_body_reports_hash_and_limits_without_pe_attribution():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)
    client, server = b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08"
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=42500, dport=80, data=b"GET /mdm.jpg HTTP/1.1\r\n\r\n"),
                           client, server), ts=100)
    partial = _pe()[:128]
    writer.writepkt(_frame(dpkt.tcp.TCP(sport=80, dport=42500, seq=500,
                                       data=b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n" + partial),
                           server, client), ts=101)
    case = (analyze_capture(output.getvalue(), "fixture.pcap"),)
    answer = answer_case(case, "¿Cuál es el SHA-256 del payload en mdm.jpg?").text
    assert "respuesta incompleta" in answer and "128 bytes capturados" in answer
    assert sha256(partial).hexdigest() in answer and "No se validó un PE completo" in answer


def test_reports_observed_pe_timestamp_and_lolbin_names():
    data = bytearray(_pe())
    struct.pack_into("<I", data, 0x88, 1704067200)
    sample = analyze_sample(bytes(data) + b"\x00C:\\Windows\\System32\\mshta.exe\x00", "fixture.exe")
    stamp = answer_case((sample,), "¿Cuál es el creation time declarado en la cabecera PE de fixture.exe?").text
    assert "2024-01-01T00:00:00+00:00" in stamp and "no verifica la fecha" in stamp
    lolbin = answer_case((sample,), "¿Qué LOLBin se observó en fixture.exe?").text
    assert "mshta.exe" in lolbin and "no verifica que se ejecutaran" in lolbin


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


def test_memory_field_prioritizes_artifacts_and_keeps_row_provenance():
    boot = [{"PID": pid, "Args": r"C:\Windows\System32\svchost.exe -k"} for pid in range(300, 320)]
    cmd = _memory("cmdline", [*boot, {"PID": 5132, "Args": r"C:\ProgramData\Worker.exe --listen 4443"}])
    services = _memory("svcscan", [
        {"Name": "System", "Binary": r"C:\Windows\System32\System.exe"},
        {"Name": "Web", "Binary": r"C:\inetpub\Web.exe"},
        {"Name": "WorkerAgent", "Binary": r"C:\ProgramData\Worker.exe"},
    ])
    files = _memory("filescan", [{"Name": r"C:\ProgramData\Worker.exe", "Offset": "0x4120"}])
    net = _memory("netscan", [
        {"PID": 434, "Owner": "Other.exe", "ForeignAddr": "8.8.8.8", "ForeignPort": 443},
        {"PID": 5132, "Owner": "Worker.exe", "ForeignAddr": "8.8.4.4", "ForeignPort": 4443},
    ])
    case = (cmd, services, files, net)
    result = answer_case(case, "¿Qué línea de comando tuvo Worker.exe en windows.cmdline?", mode="field").text
    assert result.startswith(r"C:\ProgramData\Worker.exe --listen 4443")
    assert f"Confirmado por evidencia · Memoria · cmdline.json · SHA-256 {cmd.sha256[:12]}… · windows.cmdline, fila 21, PID 5132" in result
    assert "svchost" not in result
    outside = answer_case(case, "Lista los ejecutables fuera de System32 o inetpub en memoria relacionados con la shell.").text
    assert "Worker.exe" in outside and "windows.filescan" in outside and "windows.svcscan" in outside
    assert "System.exe" not in outside and "Web.exe" not in outside
    endpoints = answer_case(case, "¿Qué conexiones al puerto 4443 aparecen en memoria?").text
    assert "[8.8.4.4]:4443" in endpoints and "Worker.exe (PID 5132)" in endpoints and "Other.exe" not in endpoints


@pytest.mark.parametrize("other_sockets", [False, True])
def test_memory_compound_pid_keeps_process_and_reports_missing_sockets(other_sockets):
    tree = _memory("pstree", [{"PID": 900, "ImageFileName": "Worker.exe", "Path": r"C:\Data\Worker.exe"}])
    processes = _memory("pslist", [{"PID": 900, "ImageFileName": "Worker.exe"}])
    commands = _memory("cmdline", [{"PID": 901, "Args": r"C:\Other.exe"}])
    network = _memory("netscan", [{"PID": 901, "Owner": "Other.exe", "ForeignAddr": "8.8.8.8", "ForeignPort": 443}])
    case = (tree, processes, commands, network) if other_sockets else (tree, processes, commands)
    answer = answer_case(case,
                         "¿Qué encontró windows.cmdline, windows.pstree y windows.netscan para el PID 900 y sus conexiones?")
    assert r"C:\Data\Worker.exe" in answer.text and "windows.pslist, fila 1, PID 900" in answer.text
    assert "windows.netscan no aportó sockets observables para el PID 900" in answer.text
    assert "Other.exe" not in answer.text and answer.focus_pid == "900"


@pytest.mark.parametrize("shell", ["reverse shell", "shell inversa"])
def test_memory_shell_question_returns_rows_without_attributing_shell(shell):
    tree = _memory("pstree", [{"PID": 900, "ImageFileName": "Worker.exe"}])
    network = _memory("netscan", [{"PID": 900, "Owner": "Worker.exe", "ForeignAddr": "8.8.4.4", "ForeignPort": 4443}])
    question = f"¿Qué proceso manejaba el tráfico saliente de la {shell} según la memoria?"
    assert memory_plugins_for_question(question, "field") == ("netscan", "pstree")
    answer = answer_case((tree, network), question)
    assert "Worker.exe (PID 900)" in answer.text and "[8.8.4.4]:4443" in answer.text
    assert "windows.pstree" in answer.text and "windows.netscan" in answer.text
    assert "queda sin confirmar" in answer.text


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


def test_parent_socket_and_startup_path_are_correlated_per_dump(tmp_path):
    path = r"C:\ProgramData\Example\Startup\helper.exe"
    tree = _memory("pstree", [
        {"PID": 1, "ImageFileName": "service.exe", "Path": r"C:\Windows\system32\service.exe", "PPID": 2},
        {"PID": 72, "ImageFileName": "helper.exe", "Path": path, "PPID": 187},
    ])
    sockets = _memory("netscan", [
        {"PID": 1, "Owner": "service.exe", "ForeignAddr": "192.0.2.8", "ForeignPort": 443},
        {"PID": 187, "Owner": "worker.exe", "ForeignAddr": "192.0.2.9", "ForeignPort": 8443},
    ])
    file = tmp_path / "first.mem"
    file.write_bytes(b"first")
    dump = register_memory_dump(file)
    network = EvidenceBuilder("network", "session.pcap", b"session")
    network.add("callback_peer", "[192.0.2.9]:8443", "paquetes 37 y 40", certainty="inferred")
    case = (network.finish(), dump.evidence(tree.observations + sockets.observations))
    q = "A trusted service launches an unfamiliar executable. What is the final full on-disk path?"
    assert memory_plugins_for_question(q, "auto") == ("pstree", "svcscan")
    assert answer_case(case, q).text.startswith(path)
    assert answer_case(case, "¿Cuál es la ruta en disco del implante de persistencia?").text.startswith(path)
    q = "The reverse shell's outbound traffic is handled by a process that spawns the implant. What is its PID?"
    assert memory_plugins_for_question(q, "auto") == ("netscan", "pstree")
    answer = answer_case(case, q)
    assert answer.focus_pid == "187" and answer.text.startswith("worker.exe (PID 187)")
    assert all(s in answer.text for s in ("paquetes 37 y 40", "windows.netscan", "windows.pstree", "PPID 187"))
    assert "service.exe" not in answer.text and "sin confirmar" in answer.text
    other = tmp_path / "other.mem"
    other.write_bytes(b"other")
    split = (dump.evidence(tree.observations), register_memory_dump(other).evidence(sockets.observations))
    assert "Proceso hijo" not in answer_case(split, q).text


def test_intel_domain_exact_hash_memory_corroboration_and_report(tmp_path):
    data = _pe()
    record = {"hash": sha256(data).hexdigest(), "source": "https://intel.example.test/sample",
              "family": "SyntheticStealer", "c2_domains": ["Beacon.example.test", "bad/?x", "127.0.0.1"]}
    sample = analyze_sample(data, "renamed.bin", intelligence=json.dumps([record]).encode())
    assert [o.value for o in sample.observations if o.kind == "sample_c2_intel"] == ["beacon.example.test"]
    record["hash"] = "a" * 64
    unrelated = analyze_sample(data, "renamed.bin", intelligence=json.dumps([record]).encode())
    assert not any(o.kind == "sample_c2_intel" for o in unrelated.observations)
    prefix = b"notbeacon.example.test\0\0"
    raw = prefix + "beacon.example.test".encode("utf-16-le") + b"\0\0"
    offset = f"offset {len(prefix):#x}"
    filename = tmp_path / "endpoint.mem"
    filename.write_bytes(raw)
    dump = register_memory_dump(filename)
    case = correlate_memory_domains((sample, dump.evidence()), dump)
    assert case == correlate_memory_domains((sample, dump.evidence()), raw)
    for question in ("El análisis muestra que el malware envía señales a su host de comando y control. ¿Qué FQDN contacta?",
                     "Which fully qualified domain name (FQDN) does the malware contact for command-and-control?"):
        result = answer_case(case, question).text
        assert "beacon.example.test" in result and "intel.example.test" in result
        assert "utf-16-le" in result and offset in result and "no demuestran" in result
        assert memory_plugins_for_question(question, "auto") == ()
    report = render_case_report(case)
    assert "beacon.example.test" in report and offset in report
    question = "Sandbox reports associate that hash with a RAT. To which malware family does the final payload belong?"
    assert answer_case(case, question).text.startswith("SyntheticStealer")
    assert memory_plugins_for_question(question, "auto") == ()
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


def test_report_prioritizes_memory_by_plugin_and_correlates_without_mixing_indicators():
    capture = EvidenceBuilder("network", "capture.pcapng", b"capture")
    capture.add("callback_port", "4443", "paquetes 3573 y 3585", certainty="inferred")
    capture.add("flow", "[10.0.2.15]:49100 → [10.0.2.4]:4443 TCP", "paquete 3585")
    capture.add("scan_source", "10.0.2.4", "paquete 74", certainty="inferred")
    for host in ("10.0.2.4", "2001:db8::22", "WATCH.EXAMPLE.TEST."):
        capture.add("http_host", host, "paquete 22")
    sample = EvidenceBuilder("sample", "updatenow.exe", b"sample")
    sample.add("packer", "UPX", "sección UPX1", certainty="inferred")
    startup = r"C:\Users\Analyst\Start Menu\Programs\Startup\update.exe"
    routine = [{"PID": pid, "ImageFileName": f"Boot{pid}.exe", "Path": r"C:\Windows\System32\boot.exe"}
               for pid in range(300, 350)]
    tree = _memory("pstree", [*routine, {"PID": 900, "PPID": 120, "ImageFileName": "updatenow.exe",
                                       "Path": r"C:\ProgramData\updatenow.exe"}])
    net = _memory("netscan", [{"PID": 900, "Owner": "updatenow.exe", "ForeignAddr": "10.0.2.4",
                              "ForeignPort": 4443, "Created": "2025-01-01T00:00:00+00:00"}])
    commands = _memory("cmdline", [
        *({"PID": row["PID"], "Args": row["Path"]} for row in routine),
        {"PID": 900, "Args": r"C:\ProgramData\updatenow.exe --worker"},
    ])
    processes = _memory("pslist", [*routine, {"PID": 900, "ImageFileName": "updatenow.exe"}])
    files = _memory("filescan", [{"Name": row["Path"]} for row in routine] + [{"Name": startup}])
    services = _memory("svcscan", [{"Name": "Worker", "Binary": r"C:\ProgramData\updatenow.exe", "PID": 900}])
    report = render_case_report((capture.finish(), sample.finish(), tree, net, commands, processes, files, services))
    executive, remaining = report.split("## 2.", 1)
    technical, remaining = remaining.split("## 3.", 1)
    assert "Evidencia de memoria destacada" in executive and "2025-01-01T00:00:00+00:00" in executive
    assert any(all(term in line for term in ("socket", "10.0.2.4", "4443", "windows.netscan", "PID 900"))
               for line in technical.splitlines())
    assert "Start Menu" in technical and "update.exe" in technical and "--worker" in technical
    assert "Observado" in technical and "PID 900" in technical and "ppid 120" in technical
    for plugin in ("netscan", "pstree", "pslist", "cmdline", "filescan", "svcscan"):
        assert f"windows.{plugin}, fila" in technical
    assert "Puerto 4443 compartido entre Memoria y Red" in remaining
    assert "Nombre updatenow.exe en Memoria y Muestra" in remaining and "sin identidad binaria verificada" in remaining
    domains = next(line for line in report.splitlines() if line.startswith("- Dominios ·"))
    ttp = next(line for line in report.splitlines() if line.startswith("- TTP ·"))
    assert domains == "- Dominios · watch.example.test"
    assert "10.0.2.4" not in ttp and "T1046" in ttp and "T1027.002" in ttp


@pytest.fixture
def blue_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")


def test_streamlit_case_chat_retains_focus_and_can_clear(blue_sessions):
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


_LISTENING_QUESTION = (
    "The newly planted shell calls back to the attacker over an uncommon but firewall-friendly port. "
    "Which listening port did the attacker use for the reverse shell?"
)


def test_listening_port_prioritizes_capture_and_distinguishes_missing_evidence():
    capture = EvidenceBuilder("network", "traffic.pcapng", b"test")
    ram = _memory("netscan", [{"PID": 12, "Owner": "test.exe", "ForeignPort": 443}])
    for case in [(), (ram,)]:
        assert "No hay una captura de red activa" in answer_case(case, _LISTENING_QUESTION).text
    assert "No observable en traffic.pcapng" in answer_case((capture.finish(),), _LISTENING_QUESTION).text
    capture.add("callback_port", "9443", "paquetes 83 (SYN) y 86 (datos TCP)", certainty="inferred")
    for question in (_LISTENING_QUESTION, "¿Qué puerto de escucha usó el atacante para la shell inversa?"):
        assert memory_plugins_for_question(question, "auto") == ()
        answer = answer_case((ram, capture.finish()), question, focus_pid="12")
        assert answer.text.startswith("9443\n") and "83 (SYN)" in answer.text
        assert "netscan" not in answer.text
    assert "netscan" in memory_plugins_for_question("Puerto de escucha según windows.netscan", "field")


def test_streamlit_network_follows_chat_and_history_alone_has_no_packets(blue_sessions, monkeypatch):
    monkeypatch.setattr("src.ui.dfir.LLMClient", lambda *args, **kwargs: None)
    script = "from src.ui.dfir import show_dfir_case\nshow_dfir_case()"
    app = AppTest.from_string(script, default_timeout=15).run()
    first = app.session_state["dfir_active_session_id"]
    network = EvidenceBuilder("network", "fixture.pcapng", b"test")
    network.add("callback_port", "9443", "paquete 130", certainty="inferred")
    app.session_state["dfir_sources"] = (network.finish(),)
    app.chat_input(key="dfir_question").set_value(_LISTENING_QUESTION).run()
    assert app.session_state["dfir_history"][-1][1].text.startswith("9443\n")
    app.button(key="dfir_new_chat").click().run()
    assert not app.exception and "dfir_sources" not in app.session_state
    app.selectbox(key="dfir_session_selector").set_value(first).run()
    assert not app.exception and app.session_state["dfir_sources"] == (network.finish(),)
    app.chat_input(key="dfir_question").set_value(_LISTENING_QUESTION).run()
    assert app.session_state["dfir_history"][-1][1].text.startswith("9443\n")
    restored = AppTest.from_string(script, default_timeout=15).run()
    restored.selectbox(key="dfir_session_selector").set_value(first).run()
    assert not restored.exception and any("Solo está disponible el historial" in w.value for w in restored.warning)
    restored.chat_input(key="dfir_question").set_value(_LISTENING_QUESTION).run()
    assert "No hay una captura de red activa" in restored.session_state["dfir_history"][-1][1].text
    app.button(key="dfir_del_chat").click().run()
    assert not app.exception and "dfir_sources" not in app.session_state
    assert any("conflicto de sesión" in w.value for w in app.warning)
    reopened = AppTest.from_string(script, default_timeout=15).run()
    assert reopened.session_state["dfir_sessions"][first] == restored.session_state["dfir_sessions"][first]


@pytest.mark.parametrize("sources", [("network",), ("sample",), ("memory",), ("network", "sample", "memory")])
def test_streamlit_active_case_report_download_and_preview(sources, tmp_path, monkeypatch, blue_sessions):
    monkeypatch.chdir(tmp_path)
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

    def record_download(label, data, file_name, mime, *, key=None, **kwargs):
        downloads[key] = (label, data, file_name, mime)
        return download_button(label, data, file_name, mime, key=key, **kwargs)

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
    image = analyze_memory_dump(path, plugins=("info", "pstree", "netscan", "svcscan"), cache_dir=tmp_path / "cache")
    assert image.disk_backed and answer_case((image,), "kernel base").text.startswith("0xdeadbeef")
    assert "código 1" in answer_case((image,), "PID").text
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
    result = parse_volatility(b"Offset\tName\n0x4200\tC:\\Data\\Service.exe\n", "exportacion.tsv")
    assert any(fact.value == r"C:\Data\Service.exe" for fact in result.observations)
    assert r"C:\Data\Service.exe" in answer_case((result,), "¿Qué archivos aparecen en el volcado?").text
    network = parse_volatility(b'[{"PID":340,"ForeignAddr":"8.8.8.8","ForeignPort":443}]', "evidencia.json")
    assert "[8.8.8.8]:443" in answer_case((network,), "¿Qué conexiones observaste en memoria?").text
    with pytest.raises(ForensicInputError, match="identificar el plugin"):
        parse_volatility(b'[{"Irrelevant":"value"}]', "evidencia.json")


def test_plugins_follow_question_or_report():
    assert memory_plugins_for_question("", "auto") == ()
    assert memory_plugins_for_question("¿Qué archivos aparecen en el volcado?", "field") == ("filescan",)
    assert memory_plugins_for_question("¿Qué argumentos se usaron?", "field") == ("cmdline",)
    assert memory_plugins_for_question("¿Qué módulos del kernel se cargaron?", "field") == ("info", "modules")
    assert memory_plugins_for_question("", "report") == ("info", "pstree", "netscan", "svcscan", "pslist", "cmdline", "filescan", "process_review")
    assert "filescan" in memory_plugins_for_question("Informe sobre archivos en el volcado", "auto")


@pytest.mark.parametrize(("failure", "diagnostic"), [
    ("symbols", "DFIR_SYMBOLS_DIR"),
    ("backend", "código 4"),
    ("format", "capa de memoria válida"),
    ("timeout", "superó su plazo de 60 segundos"),
    ("unavailable", "Volatility 3 no está disponible"),
    ("empty", "no produjo filas"),
])
def test_memory_failure_is_attributed_and_visible_in_field_and_report(tmp_path, monkeypatch, failure, diagnostic):
    from types import SimpleNamespace
    image = tmp_path / "fixture.mem"
    image.write_bytes(b"fixture")
    command = () if failure == "unavailable" else ("wsl.exe", "--distribution", "kali-linux", "--exec", "/usr/bin/vol")
    monkeypatch.setattr("src.tools.memory_forensics.forensic_tool", lambda *args, **kwargs: command)
    monkeypatch.setattr("src.tools.memory_forensics.backend_path", lambda command, path: str(path))

    def run(argv, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if failure == "empty":
            kwargs["stdout"].write(b"[]")
            return SimpleNamespace(returncode=0)
        if failure in {"symbols", "format"}:
            label = b"symbol_table_name" if failure == "symbols" else b"layer_name"
            kwargs["stderr"].write(b"Unsatisfied requirement: " + label + b" private-backend-output")
        return SimpleNamespace(returncode=4)

    monkeypatch.setattr("src.tools.memory_forensics.subprocess.run", run)
    evidence = analyze_memory_dump(image, cache_dir=tmp_path / "cache")
    assert not evidence.observations
    report = render_case_report((evidence,))
    assert diagnostic in report and "JSON/TSV" in report and "WSL · Kali" in report
    assert "Análisis de memoria sin observaciones" in report and "private-backend-output" not in report
    assert diagnostic in answer_case((evidence,), "base del kernel").text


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


def test_streamlit_registers_local_dump_and_runs_only_requested_plugin(tmp_path, monkeypatch, blue_sessions):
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
    assert calls == [("info",)]
    assert not app.multiselect and all(item.label != "Plugin de memoria" for item in app.selectbox)
    app.selectbox(key="dfir_mode").set_value("field").run()
    app.chat_input(key="dfir_question").set_value("base del kernel").run()
    assert not app.exception and calls == [("info",)]
    assert app.session_state["dfir_history"][-1][1].text.startswith("0xabc")
    app.chat_input(key="dfir_question").set_value("¿Qué conexiones observaste en memoria?").run()
    assert calls[-1] == ("netscan",)
    app.button(key="dfir_prepare_report").click().run()
    report_plugins = ("pstree", "svcscan", "pslist", "cmdline", "filescan", "process_review")
    assert app.selectbox(key="dfir_mode").value == "report" and calls[-1] == report_plugins
    assert any("fixture.mem" in item.value for item in app.markdown)
    app.run()
    assert not app.exception and calls == [("info",), ("netscan",), report_plugins]


def test_streamlit_keeps_memory_diagnostic_in_download_with_zero_observations(tmp_path, monkeypatch, blue_sessions):
    monkeypatch.chdir(tmp_path)
    image = tmp_path / "fixture.mem"
    image.write_bytes(b"fixture")
    monkeypatch.setenv("DFIR_LOCAL_ROOT", str(tmp_path))
    note = "windows.info.Info · Local. Faltan símbolos compatibles. Configura DFIR_SYMBOLS_DIR o aporta JSON/TSV."
    monkeypatch.setattr("src.ui.dfir.analyze_memory_dump", lambda dump, **kwargs: dump.evidence(notes=(note,)))
    original_download = st.download_button
    downloads = {}

    def record(label, data, file_name, mime, *, key=None, **kwargs):
        downloads[key] = data
        return original_download(label, data, file_name, mime, key=key, **kwargs)

    monkeypatch.setattr(st, "download_button", record)
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py", default_timeout=20).run()
    app.text_input(key="dfir_dump_path_0").set_value(str(image))
    next(button for button in app.button if button.label == "Incorporar archivos").click().run()
    assert not app.exception
    assert any("no produjo observaciones" in item.value for item in app.warning)
    assert any(note == item.value for item in app.text)
    assert "dfir_active_report" not in downloads
    app.button(key="dfir_prepare_report").click().run()
    assert note in downloads["dfir_active_report"]
    assert not app.session_state["dfir_sources"][0].observations
    monkeypatch.setattr("src.ui.dfir.analyze_memory_dump", lambda dump, **kwargs: dump.evidence(
        (Observation("kernel_base", "0x1234", "windows.info, fila 1"),)
    ))
    app.button(key="dfir_retry_memory").click().run()
    assert not app.exception and not app.warning
    assert "0x1234" in downloads["dfir_active_report"] and note not in downloads["dfir_active_report"]
