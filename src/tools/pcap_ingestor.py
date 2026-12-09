"""Ingesta pasiva y acotada de capturas locales."""

import re
import struct
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import PureWindowsPath

import dpkt

from src.privacy.aegisdoc import AegisDoc
from src.tools.network_forensics import PORT_SCAN_THRESHOLD, is_suspicious_domain, normalize_domain

MAX_EVIDENCE_BYTES = 25 * 1024 * 1024
CAPTURE_SUFFIXES = {".pcap", ".pcapng"}
LOG_SUFFIXES = CAPTURE_SUFFIXES | {".log", ".txt", ".json", ".jsonl", ".csv"}
_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
          b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
_SECTION = b"\x0a\x0d\x0d\x0a"
_HTTP = re.compile(rb"^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) ([^ \r\n]+) HTTP/1\.[01]$")
_STATIC_PATH = {"api", "health", "login", "metrics", "status", "v1", "v2"}


class ForensicInputError(ValueError):
    """Archivo de evidencia inválido o fuera de los límites permitidos."""


def _timestamp(ticks: int, units: int, offset: int = 0) -> str | None:
    try:
        seconds, fraction = divmod(ticks, units)
        instant = datetime.fromtimestamp(seconds + offset, timezone.utc)
        return (instant + timedelta(microseconds=fraction * 1_000_000 // units)).isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def _interface_clock(data: bytes, pos: int, end: int, order: str) -> tuple[int, int]:
    units, offset = 1_000_000, 0
    while pos + 4 <= end:
        code, size = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        padded = (size + 3) & ~3
        if code == 0:
            break
        if pos + padded > end:
            raise ForensicInputError("Opción de interfaz PCAPNG truncada.")
        if code == 9 and size == 1:
            resolution = data[pos]
            units = 2 ** (resolution & 127) if resolution & 128 else 10 ** resolution
        elif code == 14 and size == 8:
            offset = struct.unpack_from(order + "q", data, pos)[0]
        pos += padded
    return units, offset


def _frames(data: bytes):
    if data[:4] in _MAGIC:
        order = _MAGIC[data[:4]]
        if len(data) < 24 or struct.unpack_from(order + "HH", data, 4) != (2, 4):
            raise ForensicInputError("Cabecera PCAP inválida.")
        snaplen, linktype = struct.unpack_from(order + "II", data, 16)
        units = 1_000_000_000 if data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1_000_000
        pos = 24
        while pos < len(data):
            if len(data) - pos < 16:
                raise ForensicInputError("Registro PCAP truncado.")
            seconds, fraction, captured, original = struct.unpack_from(order + "IIII", data, pos)
            pos += 16
            if original > 262144 or captured > min(snaplen, original, len(data) - pos):
                raise ForensicInputError("Longitud de paquete PCAP inválida.")
            stamp = _timestamp(seconds * units + fraction, units) if fraction < units else None
            yield linktype & 0xFFFF, data[pos:pos + captured], original, stamp
            pos += captured
        return

    if data[:4] != _SECTION:
        raise ForensicInputError("Firma PCAP/PCAPNG inválida.")
    interfaces = []
    pos = 0
    order = "<"
    while pos < len(data):
        if len(data) - pos < 12:
            raise ForensicInputError("Bloque PCAPNG truncado.")
        section = data[pos:pos + 4] == _SECTION
        if section:
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(data[pos + 8:pos + 12])
            if order is None:
                raise ForensicInputError("Orden de bytes PCAPNG inválido.")
        kind, length = struct.unpack_from(order + "II", data, pos)
        end = pos + length
        if length < 12 or length % 4 or end > len(data):
            raise ForensicInputError("Longitud de bloque PCAPNG inválida.")
        if struct.unpack_from(order + "I", data, end - 4)[0] != length:
            raise ForensicInputError("Cierre de bloque PCAPNG inválido.")
        if section:
            if length < 28 or struct.unpack_from(order + "H", data, pos + 12)[0] != 1:
                raise ForensicInputError("Cabecera de sección PCAPNG inválida.")
            interfaces.clear()
        elif kind == 1:
            if length < 20:
                raise ForensicInputError("Interfaz PCAPNG inválida.")
            linktype, snaplen = struct.unpack_from(order + "H2xI", data, pos + 8)
            clock = _interface_clock(data, pos + 16, end - 4, order)
            interfaces.append((linktype, snaplen, clock))
        elif kind in (2, 3, 6):
            if length < (16 if kind == 3 else 32):
                raise ForensicInputError("Bloque de paquete PCAPNG inválido.")
            interface = 0 if kind == 3 else struct.unpack_from(order + ("H" if kind == 2 else "I"), data, pos + 8)[0]
            if interface >= len(interfaces):
                raise ForensicInputError("Interfaz de paquete PCAPNG desconocida.")
            linktype, snaplen, clock = interfaces[interface]
            stamp = None
            if kind == 3:
                original = struct.unpack_from(order + "I", data, pos + 8)[0]
                captured, start = min(original, snaplen or original), pos + 12
            else:
                upper, lower = struct.unpack_from(order + "II", data, pos + 12)
                stamp = _timestamp((upper << 32) | lower, *clock)
                captured, original = struct.unpack_from(order + "II", data, pos + 20)
                start = pos + 28
            if (original > 262144 or captured > original or (snaplen and captured > snaplen)
                    or start + ((captured + 3) & ~3) > end - 4):
                raise ForensicInputError("Longitud de paquete PCAPNG inválida.")
            yield linktype, data[start:start + captured], original, stamp
        pos = end


def _ip_packet(linktype, frame):
    if linktype in (101, 12, 228, 229):
        payload = frame
    elif linktype in (0, 108):
        payload = frame[4:]
    else:
        decoder = {1: dpkt.ethernet.Ethernet, 113: dpkt.sll.SLL, 276: dpkt.sll2.SLL2}.get(linktype)
        if decoder is None:
            return None
        return decoder(frame).data
    if payload and payload[0] >> 4 == 4:
        return dpkt.ip.IP(payload)
    if payload and payload[0] >> 4 == 6:
        return dpkt.ip6.IP6(payload)
    return None


def _endpoint(address) -> str:
    return str(address) if address.is_global and not address.is_multicast else "[REDACTED_INTERNAL_IP]"


def _http_event(payload: bytes) -> str | None:
    header, delimiter, _ = payload[:8192].partition(b"\r\n\r\n")
    if not delimiter:
        return None
    request, *headers = header.split(b"\r\n")
    match = _HTTP.fullmatch(request)
    if not match:
        return None
    method, target = match.groups()
    # Solo se conservan segmentos estáticos conocidos y una familia de agente.
    # La consulta, los parámetros, los encabezados de autenticación y el cuerpo se descartan.
    path = "/".join(
        segment if not segment or segment in _STATIC_PATH else "[segment]"
        for segment in target.split(b"?", 1)[0].decode("ascii", "replace").split("/")[:16]
    ) if target.startswith(b"/") else "[target]"
    host = ""
    agent = "other"
    for line in headers:
        key, _, value = line.partition(b":")
        if key.lower() == b"host":
            host = normalize_domain(value.strip().decode("ascii", "replace").split(":", 1)[0]) or ""
        if key.lower() == b"user-agent":
            family = re.search(rb"\b(curl|Firefox|Edg|Chrome|Safari|python-requests|Mozilla)/", value, re.I)
            if family:
                agent = family[1].decode("ascii").lower()
    return f"event=http method={method.decode('ascii')} path={path} user_agent={agent}" + (f" host={host}" if host else "")


def _dns_queries(packet, dst_port: int):
    if dst_port == 53 and isinstance(packet, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        payload = packet.data
        if isinstance(packet, dpkt.tcp.TCP):
            if len(payload) < 2:
                return
            size = int.from_bytes(payload[:2], "big")
            if len(payload) < size + 2:
                return
            payload = payload[2:2 + size]
        try:
            dns = dpkt.dns.DNS(payload)
        except (dpkt.UnpackError, ValueError, RecursionError, struct.error):
            return
        if not dns.qr:
            for question in dns.qd[:16]:
                if domain := normalize_domain(question.name):
                    yield question.name


def _application_events(packet, dst_port: int):
    if dst_port == 53:
        for name in _dns_queries(packet, dst_port):
            domain = name.lower().rstrip(".")
            verdict = " verdict=suspicious" if is_suspicious_domain(domain) else ""
            yield f"event=dns domain={domain}{verdict}"
    elif isinstance(packet, dpkt.tcp.TCP) and (event := _http_event(packet.data)):
        yield event


def summarize_pcap(data: bytes, *, max_packets: int = 5000, aegisdoc: AegisDoc | None = None) -> str:
    """Resume hasta max_packets paquetes. Solo se inspeccionan los paquetes capturados."""
    if not data or len(data) > MAX_EVIDENCE_BYTES:
        raise ForensicInputError("La captura está vacía o supera 25 MiB.")
    if not isinstance(max_packets, int) or max_packets < 1:
        raise ForensicInputError("El límite de paquetes debe ser un entero positivo.")
    flows = Counter()
    probes = defaultdict(set)
    events: dict[str, None] = {}
    processed = 0
    for index, (linktype, frame, wire_size, _) in enumerate(_frames(data)):
        if index >= max_packets:
            events["event=capture_limit"] = None
            break
        processed += 1
        try:
            ip = _ip_packet(linktype, frame)
        except (dpkt.UnpackError, ValueError, IndexError, RecursionError, struct.error):
            continue
        if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            continue
        src, dst = ip_address(ip.src), ip_address(ip.dst)
        packet = ip.data
        protocol = {dpkt.tcp.TCP: "TCP", dpkt.udp.UDP: "UDP",
                    dpkt.icmp.ICMP: "ICMP", dpkt.icmp6.ICMP6: "ICMPv6"}.get(type(packet))
        if protocol is None:
            continue
        src_port, dst_port = getattr(packet, "sport", 0), getattr(packet, "dport", 0)
        flows[src, dst, src_port, dst_port, protocol] += wire_size
        if protocol == "TCP" and packet.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK) == dpkt.tcp.TH_SYN:
            probes[src, dst].add(dst_port)
        for event in _application_events(packet, dst_port):
            events[event] = None
    if not processed:
        raise ForensicInputError("La captura no contiene paquetes.")
    lines = [
        f"event=flow src_ip={_endpoint(src)} dst_ip={_endpoint(dst)} src_port={sport} "
        f"dst_port={dport} protocol={protocol} bytes_out={size}"
        for (src, dst, sport, dport, protocol), size in flows.items()
    ]
    lines.extend(
        f"event=port_scan src_ip={_endpoint(src)} dst_ip={_endpoint(dst)} distinct_ports={len(ports)}"
        for (src, dst), ports in probes.items() if len(ports) >= PORT_SCAN_THRESHOLD
    )
    lines.extend(events)
    lines.append(f"event=capture_summary packets={processed}")
    doc = aegisdoc if aegisdoc is not None else AegisDoc()
    return doc.sanitize("\n".join(lines), sensitivity="forensic").sanitized_context


def read_network_evidence(data: bytes, filename: str) -> str:
    suffix = PureWindowsPath(filename).suffix.lower()
    if suffix not in LOG_SUFFIXES or not data or len(data) > MAX_EVIDENCE_BYTES:
        raise ForensicInputError("El archivo está vacío, supera 25 MiB o tiene un formato incompatible.")
    if suffix in CAPTURE_SUFFIXES:
        return summarize_pcap(data)
    return data.decode("utf-8-sig", errors="replace")
