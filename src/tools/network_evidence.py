"""Inventario pasivo de servicios, objetos HTTP y conexiones posteriores."""

import re
from dataclasses import dataclass

from src.tools.http_payloads import _pe


@dataclass(frozen=True)
class ServiceSignature:
    name: str
    protocol: str
    banner: re.Pattern
    advisory: tuple[bytes, str, str, str, str, str] | None = None


SERVICE_SIGNATURES = (
    ServiceSignature(
        "Apache ActiveMQ", "OpenWire", re.compile(rb"^.{4}\x01(?:\x01)?ActiveMQ", re.S),
        (b"org.springframework.context.support.ClassPathXmlApplicationContext", "java.lang.ProcessBuilder",
         "CVE-2023-46604", "https://activemq.apache.org/news/cve-2023-46604",
         "BaseDataStreamMarshaller.createThrowable", "https://issues.apache.org/jira/browse/AMQ-9370"),
    ),
    ServiceSignature("SSH", "SSH", re.compile(rb"^SSH-(?:2\.0|1\.99)-[!-~]+")),
)


class NetworkEvidence:
    def __init__(self):
        self.syns = {}
        self.banners = {}
        self.markers = {}
        self.payload_frames = {}
        self.objects = []

    def packet(self, flow, number, data, *, syn=False):
        if syn and len(self.syns) < 10000:
            self.syns.setdefault(flow, number)
        if not data:
            return
        for signature in SERVICE_SIGNATURES:
            if len(self.banners) < 128 and signature.banner.match(data[:256]):
                self.banners.setdefault(flow, (signature, number))
            if signature.advisory and len(self.markers) < 128 and signature.advisory[0] in data:
                self.markers.setdefault((flow, signature.protocol), number)
        if len(self.payload_frames) < 10000:
            self.payload_frames.setdefault(flow, (number, data.startswith((b"\x16\x03", b"\x17\x03"))))

    def response(self, flow, path, body, reference, timestamp):
        if len(self.objects) >= 256:
            return
        binary_format = ""
        if body.startswith(b"\x7fELF") and len(body) >= 52 and body[4] in (1, 2) and body[5] in (1, 2):
            binary_format = "ELF"
        elif body.startswith(b"MZ") and _pe(body, 0):
            binary_format = "PE"
        if binary_format:
            self.objects.append((flow, path, binary_format, reference, timestamp))
        if path.casefold().endswith(".xml") and body.lstrip().startswith(b"<"):
            # Lee exclusivamente nombres de clases. No interpreta XML ni sus argumentos.
            for match in re.finditer(rb"""\bclass\s*=\s*["']([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){1,12})["']""", body[:65536]):
                name = match[1].decode("ascii")
                self.objects.append((flow, path, name, reference, timestamp))
                if len(self.objects) >= 256:
                    break

    def finish(self, evidence):
        inbound_peers = {}
        for (server, peer, port, client_port), (signature, banner) in self.banners.items():
            incoming = (peer, server, client_port, port)
            if incoming not in self.syns:
                continue
            service_ref = (f"paquete {self.syns[incoming]} (SYN) → paquete {banner} "
                           f"(identificación {signature.protocol}), {peer} → {server}:{port}")
            evidence.add("network_service", signature.name, service_ref)
            evidence.add("network_service_port", port, service_ref)
            marker = self.markers.get((incoming, signature.protocol))
            if marker is None or not signature.advisory:
                continue
            _, expected_class, cve, advisory, patch_symbol, patch_source = signature.advisory
            xml_ref = next((ref for flow, _, kind, ref, _ in self.objects
                            if flow[:2] == (peer, server) and kind == expected_class
                            and (last := re.search(r"trama final (\d+), HTTP", ref)) and int(last[1]) > marker), None)
            if xml_ref is None:
                continue
            evidence.add("network_cve", cve,
                         f"paquete {marker} (referencia de clase en sesión {signature.protocol}) · {xml_ref} · {advisory}",
                         certainty="inferred")
            evidence.add("network_patch", patch_symbol, f"Referencia del fabricante · {patch_source}")
            inbound_peers[server, peer] = (marker, service_ref)

        outbound = {}
        for flow, syn in self.syns.items():
            if sent := self.payload_frames.get(flow):
                receiver = (flow[1], flow[0], flow[3], flow[2])
                received = self.payload_frames.get(receiver)
                if received and min(sent[0], received[0]) >= syn:
                    outbound.setdefault(flow[0], []).append((flow, syn, sent, received))

        for flow, path, kind, ref, timestamp in self.objects:
            if kind not in {"ELF", "PE"}:
                evidence.add("http_xml_java_class", kind, f"{path} · {ref}", timestamp=timestamp)
                continue
            name = path.rsplit("/", 1)[-1] if path.startswith("/") else ""
            if name:
                evidence.add("http_executable_name", name,
                             f"{path} · {ref} · {kind} recibido por HTTP; escritura local no verificada", timestamp=timestamp)
            evidence.add("http_artifact_server", str(flow[0]), f"{path} · {ref} · servidor de descarga del {kind}",
                         timestamp=timestamp)
            frame = re.search(r"trama final (\d+), HTTP", ref)
            if not frame:
                continue
            for connection, syn, sent, received in outbound.get(flow[1], ()):
                if syn <= int(frame[1]) or syn - int(frame[1]) > 5000:
                    continue
                peer = inbound_peers.get(connection[:2])
                contextual = bool(peer and peer[0] < int(frame[1]) and not (sent[1] or received[1]))
                label = "network_c2_candidate" if contextual else "network_followup_peer"
                evidence.add(label, str(connection[1]),
                             f"paquete {syn} (SYN saliente a {connection[1]}:{connection[3]}) · paquetes {sent[0]} y "
                             f"{received[0]} (datos bidireccionales posteriores a la transferencia {kind}) · {ref}"
                             + (f" · {peer[1]}" if contextual else ""),
                             certainty="inferred", timestamp=timestamp)
