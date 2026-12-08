"""Análisis estático de Dockerfile, Compose, Kubernetes y Terraform sin ejecutarlos."""

import re
import shlex
from collections import Counter
from collections.abc import Iterator
from pathlib import PureWindowsPath

import hcl2
import yaml
from lark.exceptions import LarkError

from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import Finding
from src.tools._findings import FindingRule

_RULES = {
    "privileged": FindingRule(
        "iac-privileged", "high", "Contenedor privilegiado",
        "El contenedor recibe permisos ampliados sobre el host.",
        "Desactivar el modo privilegiado y conceder solo las capacidades necesarias.",
        ("ISO/IEC 27001", "NIST CSF 2.0", "OWASP Top 10"),
    ),
    "root": FindingRule(
        "iac-root", "high", "Ejecución explícita como root",
        "La configuración selecciona el usuario root o UID 0.",
        "Seleccionar un UID sin privilegios y probar el acceso a los archivos necesarios.",
        ("ISO/IEC 27001", "NIST CSF 2.0"),
    ),
    "unspecified-user": FindingRule(
        "iac-user-unspecified", "medium", "Usuario de la imagen sin verificar",
        "La etapa final no fija USER y hereda el usuario de la imagen base.",
        "Establecer un usuario no root o documentar y verificar el usuario heredado.",
        ("ISO/IEC 27001", "NIST CSF 2.0"),
    ),
    "public": FindingRule(
        "iac-open-ingress", "high", "Entrada publicada sin restricción de origen",
        "La configuración publica un puerto en todas las interfaces o permite un CIDR universal.",
        "Limitar el enlace o el origen de entrada y verificar los controles de frontera.",
        ("ISO/IEC 27001", "NIST CSF 2.0", "OWASP Top 10"),
    ),
    "host-network": FindingRule(
        "iac-host-network", "medium", "Red del host compartida",
        "El contenedor comparte el espacio de red del host.",
        "Usar una red aislada y conservar solo las rutas necesarias.",
        ("ISO/IEC 27001", "NIST CSF 2.0"),
    ),
    "secret": FindingRule(
        "iac-inline-secret", "high", "Posible secreto declarado en IaC",
        "Se observó un valor literal en un campo sensible o un objeto Secret.",
        "Eliminar el valor del código, rotarlo si corresponde y usar un gestor de secretos.",
        ("ISO/IEC 27001", "NIST CSF 2.0"),
    ),
}

_SECRET_FIELD = re.compile(
    r"(?:^|[_-])(?:pass(?:word|wd)?|secret(?:[_-](?:access[_-])?key)?|api[_-]?key|"
    r"(?:access[_-]|refresh[_-]|auth[_-])?token|private[_-]?key)$", re.IGNORECASE,
)


class IaCParseError(ValueError):
    """Formato no reconocido o documento inválido, sin incluir su contenido."""


def _literal_secret(key: str, value: object) -> bool:
    if not _SECRET_FIELD.search(key) or not isinstance(value, (str, int)) or isinstance(value, bool):
        return False
    value = str(value).strip()
    return bool(value) and not value.startswith(("$", "{{", "[REDACTED", "var.", "local.", "data."))


def _root_user(value: object) -> bool:
    return value is not None and str(value).split(":", 1)[0].strip().lower() in {"root", "0"}


def _items(value: object) -> list:
    return value if isinstance(value, list) else []


def _mappings(document: object) -> Iterator[dict]:
    pending = [document]
    visited: set[int] = set()
    while pending:
        node = pending.pop()
        if not isinstance(node, (dict, list)) or id(node) in visited:
            continue
        visited.add(id(node))
        if isinstance(node, dict):
            yield node
            pending.extend(reversed(list(node.values())))
        else:
            pending.extend(reversed(node))


def _dockerfile(text: str, counts: Counter[str]) -> None:
    stage_user = None
    stages: dict[str, str | None] = {}
    stage_name = None
    has_stage = False
    for line in re.sub(r"\\\r?\n[ \t]*", " ", text).splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2 or parts[0].startswith("#"):
            continue
        operation, value = parts[0].upper(), parts[1]
        if operation == "FROM":
            if stage_name:
                stages[stage_name] = stage_user
            arguments = [part for part in value.split() if not part.startswith("--")]
            if not arguments:
                raise IaCParseError("La instrucción FROM está incompleta.")
            stage_user = stages.get(arguments[0].lower())
            stage_name = arguments[-1].lower() if len(arguments) >= 3 and arguments[-2].lower() == "as" else None
            has_stage = True
        elif operation == "USER":
            stage_user = value.split()[0].strip("\"'")
        elif operation in {"ARG", "ENV"}:
            tokens = shlex.split(value)
            if operation == "ENV" and tokens and "=" not in tokens[0]:
                counts["secret"] += _literal_secret(tokens[0], " ".join(tokens[1:]))
            else:
                for token in tokens:
                    name, _, setting = token.partition("=")
                    counts["secret"] += _literal_secret(name, setting)
    if not has_stage:
        raise IaCParseError("El Dockerfile no contiene una etapa FROM.")
    if stage_user is None:
        counts["unspecified-user"] += 1
    elif _root_user(stage_user):
        counts["root"] += 1


def _compose_port(port: object) -> bool:
    if isinstance(port, dict):
        return "published" in port and port.get("host_ip") in (None, "", "0.0.0.0", "::", "[::]")
    if isinstance(port, str):
        parts = port.rsplit(":", 2)
        return len(parts) == 2 or (len(parts) == 3 and parts[0] in ("", "0.0.0.0", "::", "[::]"))
    return False


def _compose(services: dict, counts: Counter[str]) -> None:
    for service in services.values():
        if not isinstance(service, dict):
            continue
        counts["privileged"] += service.get("privileged") is True
        counts["root"] += _root_user(service.get("user"))
        counts["host-network"] += service.get("network_mode") == "host"
        counts["public"] += sum(_compose_port(port) for port in _items(service.get("ports")))
        environment = service.get("environment")
        if isinstance(environment, list):
            for item in environment:
                if isinstance(item, str):
                    name, _, setting = item.partition("=")
                    counts["secret"] += _literal_secret(name, setting)


def _kubernetes(document: dict | list, counts: Counter[str]) -> None:
    for node in _mappings(document):
        if node.get("kind") == "Secret" and (node.get("data") or node.get("stringData")):
            counts["secret"] += 1
        counts["host-network"] += node.get("hostNetwork") is True
        pod_security = node.get("securityContext")
        pod_security = pod_security if isinstance(pod_security, dict) else {}
        for field in ("containers", "initContainers", "ephemeralContainers"):
            for container in _items(node.get(field)):
                if not isinstance(container, dict):
                    continue
                security = container.get("securityContext")
                security = security if isinstance(security, dict) else {}
                counts["privileged"] += security.get("privileged") is True
                counts["root"] += _root_user(security.get("runAsUser", pod_security.get("runAsUser")))
                for env in _items(container.get("env")):
                    if isinstance(env, dict) and isinstance(env.get("name"), str):
                        counts["secret"] += _literal_secret(env["name"], env.get("value"))
                for port in _items(container.get("ports")):
                    if isinstance(port, dict) and port.get("hostPort"):
                        counts["public"] += port.get("hostIP") in (None, "", "0.0.0.0", "::")


def _terraform(document: dict, counts: Counter[str]) -> None:
    for group in document.get("resource", []):
        if not isinstance(group, dict):
            continue
        for resource_type, resources in group.items():
            if not isinstance(resources, dict):
                continue
            for attributes in resources.values():
                if not isinstance(attributes, dict):
                    continue
                ingress = attributes.get("ingress", [])
                if resource_type.endswith("_ingress_rule") or attributes.get("type") == "ingress":
                    ingress = [attributes]
                for rule in _items(ingress):
                    if not isinstance(rule, dict):
                        continue
                    for field in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
                        ranges = rule.get(field)
                        ranges = ranges if isinstance(ranges, list) else [ranges]
                        counts["public"] += sum(item in ("0.0.0.0/0", "::/0") for item in ranges)
    for group in document.get("variable", []):
        if isinstance(group, dict):
            for name, attributes in group.items():
                if isinstance(attributes, dict):
                    counts["secret"] += _literal_secret(name, attributes.get("default"))


def scan_iac(text: str, filename: str, *, aegisdoc: AegisDoc | None = None) -> list[Finding]:
    """Recibe el contenido de un archivo. El nombre solo selecciona su formato."""
    doc = aegisdoc if aegisdoc is not None else AegisDoc()
    name = PureWindowsPath(filename).name.lower()
    suffix = PureWindowsPath(name).suffix
    counts: Counter[str] = Counter()
    try:
        if name == "dockerfile" or name.startswith("dockerfile.") or suffix == ".dockerfile":
            kind = "Dockerfile"
            _dockerfile(text, counts)
        elif suffix == ".tf":
            kind = "Terraform"
            options = hcl2.SerializationOptions(
                strip_string_quotes=True, explicit_blocks=False, with_comments=False, preserve_heredocs=False,
            )
            document = hcl2.loads(text, serialization_options=options)
            _terraform(document, counts)
            _count_mapping_secrets(document, counts)
        elif suffix in {".yaml", ".yml"}:
            kind = "YAML de infraestructura"
            for document in yaml.safe_load_all(text):
                if isinstance(document, dict) and isinstance(document.get("services"), dict):
                    _compose(document["services"], counts)
                elif isinstance(document, (dict, list)):
                    _kubernetes(document, counts)
                _count_mapping_secrets(document, counts)
        else:
            raise IaCParseError("Formato de infraestructura no compatible.")
    except IaCParseError:
        raise
    except (yaml.YAMLError, LarkError, ValueError, RecursionError):
        raise IaCParseError("No se pudo interpretar el documento de infraestructura.") from None
    return [
        rule.finding(
            agent="cloud_sec", category="cloud_sec", evidence=f"{kind}. Coincidencias: {counts[key]}.",
            aegisdoc=doc,
        )
        for key, rule in _RULES.items()
        if counts[key]
    ]


def _count_mapping_secrets(document: object, counts: Counter[str]) -> None:
    for node in _mappings(document):
        counts["secret"] += sum(
            _literal_secret(key, value) for key, value in node.items() if isinstance(key, str)
        )
