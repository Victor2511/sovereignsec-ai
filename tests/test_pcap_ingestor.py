"""Capturas sintéticas sin interfaces de red ni herramientas externas."""

import io
import struct
from ipaddress import ip_address
from unittest.mock import Mock

import dpkt
import pytest

from src.agents._common import AgentRuntime
from src.agents.blue_team_agent import run_blue_team
from src.graph.workflow import Evidence, _initial_state, run_workflow
from src.main import main
from src.memory.chroma_store import ChromaStore
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_profile
from src.tools.network_forensics import PORT_SCAN_THRESHOLD, analyze_network_logs
from src.tools.pcap_ingestor import ForensicInputError, read_network_evidence, summarize_pcap


def _ethernet(transport, src="192.168.1.25", dst="8.8.8.8"):
    protocol = dpkt.ip.IP_PROTO_TCP if isinstance(transport, dpkt.tcp.TCP) else dpkt.ip.IP_PROTO_UDP
    if ":" in src:
        packet = dpkt.ip6.IP6(src=ip_address(src).packed, dst=ip_address(dst).packed, nxt=protocol,
                              plen=len(transport), data=transport)
        ethertype = dpkt.ethernet.ETH_TYPE_IP6
    else:
        packet = dpkt.ip.IP(src=ip_address(src).packed, dst=ip_address(dst).packed, p=protocol, data=transport)
        ethertype = dpkt.ethernet.ETH_TYPE_IP
    if isinstance(transport, dpkt.udp.UDP):
        transport.ulen = len(transport)
    return bytes(dpkt.ethernet.Ethernet(type=ethertype, data=packet))


@pytest.fixture
def capture():
    dns = bytes(dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name="sample-test.onion")]))
    frames = [_ethernet(dpkt.udp.UDP(sport=12000, dport=53, data=dns))]
    frames.extend(
        _ethernet(dpkt.tcp.TCP(sport=20000, dport=port, flags=dpkt.tcp.TH_SYN))
        for port in range(1000, 1000 + PORT_SCAN_THRESHOLD)
    )
    web = (
        b"GET /api/private-value?token=query-secret HTTP/1.1\r\nHost: lab.example.test\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\nUser-Agent: curl/8.0 private-agent\r\n\r\n"
    )
    frames.append(_ethernet(dpkt.tcp.TCP(sport=12001, dport=80, data=web),
                            "fd00::12", "2606:4700:4700::1111"))
    big_frame = _ethernet(dpkt.tcp.TCP(sport=20001, dport=443, flags=dpkt.tcp.TH_ACK, data=b"x" * 64000))
    records = [struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame for frame in frames]
    truncated = struct.pack("<IIII", 1, 0, 96, len(big_frame)) + big_frame[:96]
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + b"".join(records) + truncated * 900


def test_pcap_summary_and_signals(capture):
    summary = summarize_pcap(capture)
    for secret in ("192.168.1.25", "fd00::12", "private-value", "query-secret", "dXNlcjpwYXNz", "private-agent"):
        assert secret not in summary
    assert "[REDACTED_INTERNAL_IP]" in summary
    assert "path=/api/[segment] user_agent=curl host=lab.example.test" in summary
    result = analyze_network_logs(summary)
    assert set(result.external_ips) == {"8.8.8.8", "2606:4700:4700::1111"}
    assert result.suspicious_domains == ("sample-test.onion",)
    assert {item["id"] for item in result.findings} == {
        "soc-port-scan", "soc-high-egress", "soc-suspicious-domain",
    }
    limited = summarize_pcap(capture, max_packets=1)
    assert "event=capture_limit" in limited and "packets=1" in limited


def test_pcapng_and_invalid_capture(capture):
    output = io.BytesIO()
    writer = dpkt.pcapng.Writer(output)
    writer.writepkt(_ethernet(dpkt.tcp.TCP(sport=12345, dport=443)), ts=1)
    assert "dst_ip=8.8.8.8" in summarize_pcap(output.getvalue())
    for bad in (b"", b"bad magic", capture[:24], capture[:-1], output.getvalue()[:-1]):
        with pytest.raises(ForensicInputError):
            summarize_pcap(bad)
    with pytest.raises(ForensicInputError):
        summarize_pcap(capture, max_packets=0)


@pytest.mark.parametrize("line", [
    '{"id.orig_h":"192.168.1.25","id.resp_h":"8.8.8.8","orig_bytes":55000000}',
    '{"src_ip":"192.168.1.25","dest_ip":"8.8.8.8","flow":{"bytes_toserver":55000000}}',
    "src_ip,dst_ip,bytes_out\n192.168.1.25,8.8.8.8,55000000",
    "#fields\tid.orig_h\tid.resp_h\torig_bytes\n192.168.1.25\t8.8.8.8\t55000000",
])
def test_structured_logs(line):
    result = analyze_network_logs(read_network_evidence(line.encode(), "events.log"))
    assert result.external_ips == ("8.8.8.8",)
    assert [item["id"] for item in result.findings] == ["soc-high-egress"]


def test_blue_team_and_workflow_capture(capture, tmp_path):
    profile = load_profile("lite", environ={})
    llm = Mock(spec=LLMClient)
    llm.generate.return_value = "Revisión forense."
    runtime = AgentRuntime(profile=profile, store=ChromaStore(tmp_path, profile=profile), llm=llm)
    summary = read_network_evidence(capture, "sample.pcap")
    state = _initial_state("Simulación", "lite")
    for result in (
        run_blue_team(state, runtime, logs=summary),
        run_workflow("Simulación", Evidence(summary, "logs", "sample.pcap"), runtime=runtime),
    ):
        assert "soc-port-scan" in {item["id"] for item in result["findings"]}
        assert "port_scan" in result["artifacts"]["blue_team_sigma_yml"]
        assert "sample-test.onion" in result["artifacts"]["blue_team_yara"]
    assert "## Anexo técnico" in result["artifacts"]["final_report_md"]
    assert result["contains_sensitive_data"]
    assert "192.168.1.25" not in result["sanitized_context"]


def test_cli_detects_capture_without_explicit_kind(capture, tmp_path, monkeypatch, capsys):
    path = tmp_path / "synthetic.PCAP"
    path.write_bytes(capture)
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma"))
    monkeypatch.setenv("LLM_PROVIDER", "disabled-for-test")
    assert main(["run", "--profile", "lite", "--evidence-file", str(path)]) == 0
    report = capsys.readouterr().out
    assert "Posible barrido de puertos" in report
    assert "192.168.1.25" not in report
