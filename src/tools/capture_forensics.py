"""Extrae referencias de campo de PCAP y PCAPNG para el caso Blue Team."""

import re
import struct
from collections import OrderedDict, defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import PureWindowsPath
from urllib.parse import unquote

import dpkt

from src.privacy.aegisdoc import AegisDoc
from src.tools.dfir_evidence import CaseEvidence, EvidenceBuilder
from src.tools.dfir_native import inspect_tshark
from src.tools.network_evidence import NetworkEvidence
from src.tools.dfir_transfers import Transfers
from src.tools.network_forensics import PORT_SCAN_THRESHOLD, analyze_network_logs, normalize_domain
from src.tools.pcap_ingestor import ForensicInputError, _HTTP, _dns_queries, _frames, _ip_packet, summarize_pcap

_HTTP_STATUS = re.compile(rb"^HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)")
_MULTIPART_FILENAME = re.compile(rb'(?im)^content-disposition:[^\r\n]{0,512};[ \t]*filename="([^"\r\n]{1,260})"')
_SENSITIVE_HEADER_VALUE = re.compile(r"(?i)(?:password|token|secret|authorization)\s*[:=]")
_REQUEST_PREFIXES = (
    b"GET ", b"HEAD ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"TRACE ", b"HTTP/1.",
)
DEFAULT_STREAM_BYTES = 2 * 1024 * 1024
MAX_STREAM_BYTES = 4 * 1024 * 1024
_SHELL_BANNER = re.compile(
    rb"(?im)^(?:Microsoft Windows \[Version [0-9.]+\]|Windows PowerShell(?:\r?$)|"
    rb"PS [A-Z]:\\[^\r\n>]{0,160}>|[a-z0-9_.-]+@[a-z0-9_.-]+:[^\r\n]{0,160}[#$][ \t]*(?:\r?$))"
)


def _protocol_prefix(data: bytes, sport: int, dport: int) -> str:
    if dport == 53:
        return "dns"
    if 445 in (sport, dport) and data[0] == 0:
        return "smb"
    if data.startswith(b"\x16") and (len(data) == 1 or data[1] == 3):
        return "tls"
    if any(data.startswith(prefix) or prefix.startswith(data) for prefix in _REQUEST_PREFIXES):
        return "http"
    return ""


def _message_length(data: bytes, protocol: str, *, head_response: bool = False) -> int:
    if protocol == "dns":
        return 2 + int.from_bytes(data[:2], "big") if len(data) >= 2 else 0
    if protocol == "smb":
        return 4 + int.from_bytes(data[1:4], "big") if len(data) >= 4 else 0
    if protocol == "tls":
        return 5 + int.from_bytes(data[3:5], "big") if len(data) >= 5 else 0
    header, marker, body = data.partition(b"\r\n\r\n")
    if not marker:
        return 0
    start = len(header) + 4
    status = _HTTP_STATUS.match(header)
    if status and (head_response or status[1].startswith(b"1") or status[1] in (b"204", b"304")):
        return start
    if re.search(rb"(?im)^transfer-encoding:[^\r\n]*\bchunked\b", header):
        offset = 0
        while offset < len(body):
            end = body.find(b"\r\n", offset)
            if end < 0 or end - offset > 128:
                return 0
            token = body[offset:end].split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", token):
                return 0
            size = int(token, 16)
            offset = end + 2
            if not size:
                if body[offset:offset + 2] == b"\r\n":
                    return start + offset + 2
                trailers = body.find(b"\r\n\r\n", offset)
                return start + trailers + 4 if trailers >= 0 else 0
            offset += size
            if body[offset:offset + 2] != b"\r\n":
                return 0
            offset += 2
        return 0
    length = re.search(rb"(?im)^content-length:[ \t]*([0-9]{1,8})[ \t]*\r?$", header)
    if length:
        return start + int(length[1])
    if not status and b"multipart/form-data" in header.lower():
        return len(data)
    return 0 if status else start


def _tcp_messages(packet, flow, number, buffers, stream_bytes, transfers, flush):
    if packet.flags & dpkt.tcp.TH_SYN and (pending := buffers.pop(flow, None)):
        flush(flow, pending[2], pending[3], pending[4], False)
    if not packet.data:
        if packet.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST) and (pending := buffers.pop(flow, None)):
            clean_close = bool(packet.seq == pending[0] and packet.flags & dpkt.tcp.TH_FIN
                               and not packet.flags & dpkt.tcp.TH_RST)
            flush(flow, pending[2], pending[3], pending[4], clean_close)
        return
    previous = buffers.pop(flow, None)
    if previous and packet.seq != previous[0]:
        if packet.seq == previous[1]:
            buffers[flow] = previous
            return
        flush(flow, previous[2], previous[3], previous[4], False)
        previous = None
    combined = (previous[2] if previous else b"") + packet.data
    data = combined[:stream_bytes]
    first_packet = previous[3] if previous else number
    while data:
        protocol = _protocol_prefix(data, packet.sport, packet.dport)
        if not protocol:
            return
        size = _message_length(data, protocol, head_response=protocol == "http" and transfers.is_head_response(flow))
        if not size or size > len(data):
            break
        yield protocol, data[:size], first_packet
        data = data[size:]
        first_packet = number
    if data and len(combined) <= stream_bytes and not packet.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
        if len(buffers) >= min(128, 16 * 1024 * 1024 // stream_bytes):
            evicted, pending = buffers.popitem(last=False)
            flush(evicted, pending[2], pending[3], pending[4], False)
        buffers[flow] = ((packet.seq + len(packet.data)) & 0xFFFFFFFF, previous[1] if previous else packet.seq,
                         data, first_packet, number)
    elif data:
        clean_close = bool(len(combined) <= stream_bytes and packet.flags & dpkt.tcp.TH_FIN
                           and not packet.flags & dpkt.tcp.TH_RST)
        flush(flow, data, first_packet, number, clean_close)


def _http(payload: bytes, doc: AegisDoc):
    header, found, body = payload.partition(b"\r\n\r\n")
    if not found:
        return
    start, *headers = header.split(b"\r\n")
    if request := _HTTP.fullmatch(start):
        yield "http_method", request[1].decode("ascii")
        if request[2].startswith(b"/"):
            path = request[2].split(b"?", 1)[0].split(b"#", 1)[0].decode("ascii", "replace")
            decoded = unquote(path)
            if doc.sanitize(decoded, sensitivity="forensic").sanitized_context == decoded and not _SENSITIVE_HEADER_VALUE.search(decoded):
                yield "http_path", path
    elif status := _HTTP_STATUS.match(start):
        yield "http_status", status[1].decode("ascii")
    else:
        return
    multipart_request = False
    for line in headers:
        key, _, value = line.partition(b":")
        key = key.lower()
        if kind := {
            b"user-agent": "http_user_agent", b"server": "http_server",
            b"x-powered-by": "http_server", b"host": "http_host",
        }.get(key):
            yield kind, value.strip().decode("latin-1")
        if key == b"content-type" and value.lstrip().lower().startswith(b"multipart/form-data"):
            multipart_request = True
    if request and multipart_request:
        for item in _MULTIPART_FILENAME.finditer(body):
            yield "http_filename", item[1].decode("utf-8", "replace")


def _smb(payload: bytes):
    if len(payload) < 4 or payload[0] != 0:
        return
    length = int.from_bytes(payload[1:4], "big")
    if length < 64 or length > len(payload) - 4:
        return
    message = payload[4:4 + length]
    if message[:4] != b"\xfeSMB" or struct.unpack_from("<H", message, 4)[0] != 64:
        return
    if struct.unpack_from("<I", message, 16)[0] & 1:
        return
    command = struct.unpack_from("<H", message, 12)[0]
    if command == 3 and len(message) >= 72 and struct.unpack_from("<H", message, 64)[0] == 9:
        flags = struct.unpack_from("<H", message, 66)[0]
        if flags & 4:
            return
        kind, field, minimum = "unc_path", 68, 72
    elif command == 5 and len(message) >= 120 and struct.unpack_from("<H", message, 64)[0] == 57:
        kind, field, minimum = "smb_filename", 108, 120
    else:
        return
    offset, size = struct.unpack_from("<HH", message, field)
    next_command = struct.unpack_from("<I", message, 20)[0]
    limit = min(next_command or length, length)
    if offset >= minimum and 0 < size <= 1024 and size % 2 == 0 and offset + size <= limit:
        try:
            value = message[offset:offset + size].decode("utf-16-le")
        except UnicodeError:
            return
        if kind != "unc_path" or value.startswith("\\\\"):
            yield kind, value


def _tls_names(payload: bytes):
    # El ClientHello y su extensión SNI tienen que estar completos en el registro.
    if not payload.startswith(b"\x16\x03"):
        return
    try:
        record = dpkt.ssl.TLSRecord(payload)
        handshake = dpkt.ssl.TLSHandshake(record.data)
        if not isinstance(handshake.data, dpkt.ssl.TLSClientHello):
            return
        for kind, extension in getattr(handshake.data, "extensions", ()):
            if kind != 0 or len(extension) < 5:
                continue
            total, name_type, length = struct.unpack_from("!HBH", extension)
            if total != len(extension) - 2 or name_type != 0 or length + 5 > len(extension):
                continue
            name = extension[5:5 + length].decode("ascii")
            if normalize_domain(name):
                yield name
    except (dpkt.UnpackError, dpkt.ssl.SSL3Exception, ValueError, IndexError, struct.error):
        return


def analyze_capture(
    data: bytes, filename: str, *, max_packets: int = 50000, aegisdoc: AegisDoc | None = None,
    stream_bytes: int = DEFAULT_STREAM_BYTES, progress=None,
) -> CaseEvidence:
    if not 16 * 1024 <= stream_bytes <= MAX_STREAM_BYTES:
        raise ForensicInputError("El límite TCP debe estar entre 16 KiB y 4 MiB.")
    doc = aegisdoc if aegisdoc is not None else AegisDoc()
    evidence = EvidenceBuilder("network", filename, data, doc)
    summary = summarize_pcap(data, max_packets=max_packets, aegisdoc=doc)
    signals = analyze_network_logs(summary, aegisdoc=doc)
    probe_ports = defaultdict(dict)
    buffers = OrderedDict()
    syns = {}
    file_requests = set()
    web_accesses = {}
    callbacks = {}
    trace = NetworkEvidence()
    transfers = Transfers(trace.response)
    stream_ids = {}

    def http_reference(flow, first, last):
        stream = stream_ids.setdefault(frozenset(((flow[0], flow[2]), (flow[1], flow[3]))), len(stream_ids))
        frames = f"paquete {first}" if first == last else f"paquetes {first}–{last}"
        return f"{frames}, flujo TCP local {stream}, trama final {last}"

    def flush_http(flow, data, first, last, clean_close):
        if data.startswith(b"HTTP/1."):
            transfers.flush_http(data, flow, http_reference(flow, first, last), None, evidence, clean_close=clean_close)
    for number, (linktype, frame, _, timestamp) in enumerate(_frames(data), 1):
        if number > max_packets:
            evidence.limitations.append(f"Se examinaron los primeros {max_packets} paquetes.")
            break
        try:
            ip = _ip_packet(linktype, frame)
        except (dpkt.UnpackError, ValueError, IndexError, RecursionError, struct.error):
            continue
        if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            continue
        source, destination = ip_address(ip.src), ip_address(ip.dst)
        ref = f"paquete {number}"
        evidence.add("source_ip", str(source), ref, timestamp=timestamp)
        evidence.add("destination_ip", str(destination), ref, timestamp=timestamp)
        packet = ip.data
        if not isinstance(packet, (dpkt.tcp.TCP, dpkt.udp.UDP)):
            continue
        protocol = "TCP" if isinstance(packet, dpkt.tcp.TCP) else "UDP"
        endpoints = f"[{source}]:{packet.sport} → [{destination}]:{packet.dport} {protocol}"
        evidence.add("flow", endpoints, ref, timestamp=timestamp)
        evidence.add("destination_port", packet.dport, f"{ref}, {endpoints}", timestamp=timestamp)
        if isinstance(packet, dpkt.udp.UDP):
            for name in _dns_queries(packet, packet.dport):
                evidence.add("domain", name, f"{ref}, consulta DNS", timestamp=timestamp)
        else:
            if packet.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK) == dpkt.tcp.TH_SYN:
                probe_ports[source, destination].setdefault(packet.dport, (number, timestamp))
                syns[source, destination, packet.sport, packet.dport] = number
            reverse = (destination, source, packet.dport, packet.sport)
            direct = (source, destination, packet.sport, packet.dport)
            trace.packet(direct, number, packet.data,
                            syn=packet.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK) == dpkt.tcp.TH_SYN)
            if packet.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK) == dpkt.tcp.TH_SYN and timestamp:
                preceding = web_accesses.get((destination, source))
                if preceding:
                    access_ref, access_time = preceding
                    age = (datetime.fromisoformat(timestamp) - datetime.fromisoformat(access_time)).total_seconds()
                    if 0 <= age <= 120:
                        callbacks[direct] = (number, access_ref)
            if packet.data:
                for direction in (direct, reverse):
                    if candidate := callbacks.pop(direction, None):
                        syn_number, access_ref = candidate
                        evidence.add("callback_port", direction[3],
                                     f"{access_ref}; paquetes {syn_number} (SYN) y {number} (datos TCP), destino {direction[1]}",
                                     certainty="inferred", timestamp=timestamp)
                        evidence.add("callback_peer", f"[{direction[1]}]:{direction[3]}",
                                     f"paquetes {syn_number} y {number}", certainty="inferred", timestamp=timestamp)
            if _SHELL_BANNER.search(packet.data[:4096]):
                evidence.add("shell_banner", "Indicio textual compatible con un banner o prompt de shell",
                             f"{ref}, {endpoints}", certainty="inferred", timestamp=timestamp)
                flow = direct if direct in syns else reverse
                if flow in syns:
                    evidence.add("reverse_port", flow[3],
                                 f"paquete {syns[flow]} (SYN) y {number} (indicio de shell), {endpoints}",
                                 certainty="inferred", timestamp=timestamp)
            messages = _tcp_messages(packet, direct, number, buffers, stream_bytes, transfers, flush_http)
            for index, (protocol, payload, first) in enumerate(messages, 1):
                packet_ref = ref if first == number else f"paquetes {first}–{number}"
                if protocol == "http":
                    transfers.http(payload, direct, http_reference(direct, first, number), timestamp, evidence)
                    fields = list(_http(payload, doc))
                    message_ref = f"{packet_ref}, HTTP" + (f", mensaje {index}" if index > 1 else "")
                    observed_fields = dict(fields)
                    if "http_method" in observed_fields:
                        evidence.add("http_peer", str(destination), message_ref, timestamp=timestamp)
                    for kind, value in fields:
                        evidence.add(kind, value, message_ref, timestamp=timestamp)
                        if kind == "http_path" and timestamp:
                            name = PureWindowsPath(unquote(value)).name.casefold()
                            if (source, destination, name) in file_requests:
                                web_accesses[source, destination] = (f"{packet_ref}, HTTP solicitó {name}", timestamp)
                        if kind == "http_user_agent" and re.search(r"\bNmap(?: Scripting Engine)?\b", value, re.I):
                            evidence.add("http_tool", "nmap", f"{packet_ref}, User-Agent declarado",
                                         certainty="inferred", timestamp=timestamp)
                elif protocol == "smb":
                    connection = frozenset(((source, packet.sport), (destination, packet.dport)))
                    transfers.smb(payload, connection, packet_ref, timestamp, evidence)
                    for kind, value in _smb(payload):
                        evidence.add(kind, value, f"{packet_ref}, solicitud SMB2", timestamp=timestamp)
                        if kind == "smb_filename":
                            name = PureWindowsPath(value).name.casefold()
                            if name.endswith((".aspx", ".ashx", ".php", ".jsp")):
                                file_requests.add((source, destination, name))
                elif protocol == "tls":
                    for name in _tls_names(payload):
                        evidence.add("tls_sni", name, f"{packet_ref}, TLS ClientHello", timestamp=timestamp)
                else:
                    for name in _dns_queries(dpkt.tcp.TCP(data=payload), packet.dport):
                        evidence.add("domain", name, f"{packet_ref}, consulta DNS", timestamp=timestamp)
    for (source, destination), ports in probe_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            first, timestamp = next(iter(ports.values()))
            evidence.add(
                "scan_source", str(source),
                f"paquete {first} y siguientes, {len(ports)} puertos TCP SYN hacia {destination}",
                certainty="inferred", timestamp=timestamp,
            )
    for flow, pending in buffers.items():
        flush_http(flow, pending[2], pending[3], pending[4], False)
    inspect_tshark(data, max_packets, evidence, progress=progress)
    trace.finish(evidence)
    evidence.limitations.append(
        f"Reconstrucción TCP contigua: hasta {stream_bytes // 1024} KiB pendientes por dirección. "
        "Los huecos, segmentos fuera de orden y cifrado pueden impedir la reconstrucción local."
    )
    return evidence.finish(tuple(signals.findings))
