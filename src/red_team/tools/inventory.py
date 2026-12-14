"""Normalización de inventarios guardados. Nunca conserva argumentos ni scripts."""
from dataclasses import dataclass
import re
from xml.etree import ElementTree

from src.red_team.scope import ScopePolicy


@dataclass(frozen=True)
class Service:
    transport: str
    port: int
    state: str
    name: str
    version_info: str


@dataclass(frozen=True)
class Record:
    asset: str
    kind: str
    excerpt: str
    locator: str
    service: Service | None = None


_STATES = {"open", "filtered", "closed", "open|filtered", "closed|filtered", "unfiltered"}
_CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,12}\b", re.I)


def declared_cves(text: str) -> tuple[str, ...]:
    return tuple(sorted({m[0].upper() for m in _CVE.finditer(text)}))


def _service(target, proto, port, state, name, version, ref):
    if proto not in {"tcp", "udp", "sctp"} or state not in _STATES or not re.fullmatch(r"[0-9]{1,5}", port):
        raise ValueError("Protocolo, puerto o estado inválido.")
    number = int(port)
    if not 1 <= number <= 65535:
        raise ValueError("Puerto inválido.")
    name = name if re.fullmatch(r"[\w.+/?|-]{1,80}", name) else ""
    version = " ".join(version.split())
    if not re.fullmatch(r"[\w .+()|,/-]{1,160}", version) or re.search(
        r"\b(?:password|secret|bearer|token|credential|cookie|passwd)\b", version, re.I
    ):
        version = ""
    value = Service(proto, number, state, name, version)
    summary = " ".join(filter(None, (f"{proto}/{number}", state, name, version)))
    return Record(target, "service", summary, ref, value)


def _check(value, target, scope):
    if scope.require(value) != target:
        raise ValueError("El inventario contiene un activo distinto del declarado.")


def _xml(text, target, scope):
    if "<!ENTITY" in text.upper() or "\0" in text:
        raise ValueError("XML con entidades o codificación no admitida.")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise ValueError("XML de inventario inválido.") from exc
    if root.tag != "nmaprun":
        raise ValueError("Se esperaba nmaprun.")
    for index, node in enumerate(root.findall("host"), 1):
        addresses = [a.get("addr", "") for a in node.findall("address") if a.get("addrtype") != "mac"]
        if not addresses:
            raise ValueError("Host sin dirección.")
        for address in addresses:
            _check(address, target, scope)
        for i, port in enumerate(node.findall("ports/port"), 1):
            proto, number = port.get("protocol"), port.get("portid", "")
            state, service = port.find("state"), port.find("service")
            ref = f"host[{index}] · port[{i}] · {proto}/{number}"
            attrs = service.attrib if service is not None else {}
            version = " ".join(attrs.get(key, "") for key in ("product", "version"))
            yield _service(target, proto, number, state.get("state") if state is not None else None,
                           attrs.get("name", ""), version, ref)
            for n, script in enumerate(port.findall("script"), 1):
                for cve in declared_cves(script.get("output", "")):
                    yield Record(target, "cve_reference", f"{cve} · {proto}/{number}", f"{ref} · script[{n}]")


def inventory(text: str, target: str, scope: ScopePolicy):
    if text.lstrip().startswith("<"):
        yield from _xml(text, target, scope)
        return
    header = False
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 65536:
            raise ValueError("Fila de inventario excesiva.")
        line = line.strip()
        if line.startswith("Nmap scan report for "):
            label = line.removeprefix("Nmap scan report for ")
            _check(label.split()[-1].strip("()") if label else "", target, scope)
            header = True
        elif line.startswith("Host:"):
            header = False
            _check(line.removeprefix("Host:").strip().partition(" ")[0].split("\t")[0], target, scope)
            _, sep, ports = line.partition("Ports:")
            if not sep:
                continue
            for j, col in enumerate(ports.partition("\t")[0].strip().split(", "), 1):
                parts = col.split("/")
                if len(parts) < 7:
                    raise ValueError("Registro grepeable incompleto.")
                yield _service(target, parts[2], parts[0], parts[1], parts[4], parts[6], f"línea {i} · registro {j}")
        elif re.match(r"^\d+/", line):
            parts = line.split(maxsplit=3)
            if not header or len(parts) < 3:
                raise ValueError("Se requiere el encabezado del host y la fila completa.")
            port, _, proto = parts[0].partition("/")
            yield _service(target, proto, port, parts[1], parts[2], parts[3] if len(parts) == 4 else "", f"línea {i}")
