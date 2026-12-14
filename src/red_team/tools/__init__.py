"""Lectores pasivos. Las entradas siempre son exportaciones existentes."""
from dataclasses import replace
import json
import re
from urllib.parse import urlsplit

from src.privacy.aegisdoc import AegisDoc
from src.red_team.remediation import classify
from src.red_team.scope import ScopePolicy, asset
from src.red_team.tools.inventory import Record, declared_cves, inventory
from src.tools.red_wrappers import review_http_snapshot

FORMATS = ("nmap", "nxc", "smbclient", "bloodhound", "gobuster", "katana", "curl", "har",
           "sqlmap", "xsstrike", "metasploit", "findings", "caido-har", "sharphound", "rusthound")
JSON_FORMATS = {"bloodhound", "sharphound", "rusthound", "har", "caido-har"}


_AUTH_ERROR = re.compile(
    r"\b(?:(?:NT_)?STATUS_(?:LOGON_FAILURE|ACCESS_DENIED|ACCOUNT_LOCKED_OUT)|KDC_ERR_PREAUTH_FAILED)\b", re.I,
)


def _headers(target, lines, locator, doc):
    if not target.startswith(("https://", "http://")):
        raise ValueError("Las cabeceras necesitan una URL en alcance.")
    allow = {"content-type", "access-control-allow-origin", "strict-transport-security",
             "content-security-policy", "x-content-type-options"}
    selected = []
    for line in lines:
        if "\n" in line or "\r" in line:
            raise ValueError("Cabecera HTTP multilínea inválida.")
        if line.partition(":")[0].lower() in allow:
            selected.append(line)
    for finding in review_http_snapshot("\n".join(selected), target_scope=target, aegisdoc=doc):
        excerpt = finding["evidence_sanitized"]
        if finding["id"] == "surface-headers":
            excerpt = "Ausentes en la captura · " + excerpt
        yield Record(target, finding["id"], excerpt, locator)


def _http(url, status, locator, scope, target):
    # Nunca almacenar consultas, material de autenticación ni cuerpos de respuesta.
    if any(not c.isprintable() for c in url):
        raise ValueError("URL con caracteres de control.")
    parsed = urlsplit(url)
    clean = scope.require(parsed._replace(query="", fragment="").geturl())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Se esperaba URL HTTP absoluta.")
    if target != clean and asset(parsed.hostname) != target:
        raise ValueError("La URL no coincide con el activo declarado.")
    if status is not None and not re.fullmatch(r"[1-5]\d{2}", str(status)):
        raise ValueError("Código HTTP inválido.")
    return Record(clean, "http", f"HTTP {status or 'sin estado'}", locator)


def _rows(fmt, text, target, scope, doc_filter):
    if fmt == "nmap":
        yield from inventory(text, target, scope)
        return
    if fmt in {"bloodhound", "sharphound", "rusthound"}:
        doc = json.loads(text)
        category = doc["meta"]["type"]
        if category not in ("users", "groups", "computers", "domains", "ous", "gpos", "containers"):
            raise ValueError("Categoría de inventario AD desconocida.")
        if not isinstance(doc["data"], list):
            raise ValueError("Inventario AD inválido.")
        active = known = 0
        for row in doc["data"]:
            if scope.require(row["Properties"]["domain"]) != target:
                raise ValueError("Objeto de otro dominio.")
            flag = row["Properties"].get("enabled")
            if type(flag) is bool:
                active += int(flag)
                known += 1
        yield Record(target, "ad", f"{category} · {len(doc['data'])} objetos", "data")
        if known:
            yield Record(target, "ad", f"{category} · habilitados {active} de {known} con estado",
                         "data[].Properties.enabled")
        return
    if fmt in {"har", "caido-har"}:
        entries = json.loads(text)["log"]["entries"]
        for n, entry in enumerate(entries, 1):
            ref = f"log.entries[{n - 1}]"
            response = entry["response"]
            record = _http(entry["request"]["url"], response["status"], ref, scope, target)
            yield record
            headers = (h["name"] + ": " + h["value"] for h in response["headers"])
            yield from _headers(record.asset, headers, ref, doc_filter)
        return
    if fmt == "curl":
        for n, block in enumerate(re.split(r"\r?\n\r?\n", text.strip()), 1):
            lines = block.splitlines()
            if not lines or not (match := re.match(r"HTTP/[\d.]+ ([1-5]\d{2})\b", lines[0])):
                raise ValueError("Se esperaba una exportación de cabeceras HTTP sin cuerpo.")
            ref = f"respuesta {n}"
            yield _http(target, match[1], ref, scope, target)
            yield from _headers(target, lines[1:], ref, doc_filter)
        return
    for n, line in enumerate(text.splitlines(), 1):
        ref = f"línea {n}"
        if len(line) > 16384:
            raise ValueError("Fila de evidencia demasiado larga.")
        if fmt in {"nxc", "smbclient"}:
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if fmt == "findings":
            summary = " ".join(line.split())
            if not summary:
                continue
            if len(summary) > 500 or not summary.isprintable():
                raise ValueError("Cada hallazgo debe contener hasta 500 caracteres imprimibles.")
            # Nunca trasladar URLs con consultas, cookies o material criptográfico al informe.
            if re.search(r"(?i)-----BEGIN|(?:cookie|authorization)\s*:|://\S*[?@]|[?&]\w+=|"
                         r"\b(?:clave|contrase[nñ]a|token|pwd|secret)\s*[:=]", summary):
                raise ValueError("Retira los datos sensibles de los hallazgos.")
            yield Record(target, "reported-" + classify(summary), summary, ref)
        elif fmt == "nxc":
            parts = line.split(maxsplit=4)
            if len(parts) < 5 or parts[0].lower() not in {"smb", "ldap", "winrm", "mssql"}:
                continue
            if scope.require(parts[1]) != target or not 1 <= int(parts[2]) <= 65535:
                raise ValueError("Activo o puerto incoherente.")
            if failure := _AUTH_ERROR.search(parts[4]):
                yield Record(target, "auth_error", f"{parts[0].upper()}/{int(parts[2])} · {failure[0].upper()}", ref)
                continue
            signing = re.search(r"\(signing:\s*(true|false)\)", parts[4], re.I)
            if signing and parts[0].lower() == "smb":
                yield Record(target, "signing", f"SMB/{int(parts[2])} signing={signing[1].lower()}", ref)
            elif "[*]" in parts[4]:
                yield Record(target, "service", f"{parts[0].upper()}/{int(parts[2])}", ref)
        elif fmt == "smbclient":
            if failure := _AUTH_ERROR.search(line):
                yield Record(target, "auth_error", f"SMB · {failure[0].upper()}", ref)
                continue
            category = line.partition("|")[0]
            if category in {"Disk", "IPC", "Printer"}:
                yield Record(target, "share_type", category, ref)
        elif fmt == "gobuster":
            match = re.match(r"^(/\S*)\s+\(Status:\s*(\d{3})\)", line.strip())
            if match:
                if not target.startswith(("http://", "https://")) or match[1].startswith("//"):
                    raise ValueError("Se necesita una URL base válida.")
                url = urlsplit(target)._replace(path=match[1]).geturl()
                yield _http(url, match[2], ref, scope, asset(urlsplit(target).hostname))
        elif fmt == "katana":
            if line.startswith("{"):
                doc = json.loads(line)
                yield _http(doc["request"]["endpoint"], doc.get("response", {}).get("status_code"), ref, scope, target)
            elif line.startswith(("https://", "http://")):
                yield _http(line.strip(), None, ref, scope, target)
        elif fmt in {"sqlmap", "xsstrike", "metasploit"}:
            # Solo indicios de informes previos. Descartar parámetros, credenciales y material de explotación.
            if re.search(r"\b(?:appears to be injectable|is vulnerable|vulnerable component|is injectable)\b", line, re.I):
                if not re.search(r"\b(?:not|negative|false positive|no)\b", line, re.I):
                    codes = declared_cves(line)
                    suffix = " · " + ", ".join(codes[:10]) if codes else ""
                    yield Record(target, "alert", f"{fmt} · aviso pendiente de revisión{suffix}", ref)


def parse_export(fmt: str, data: bytes, target: str, scope: ScopePolicy) -> list[Record]:
    if fmt not in FORMATS or not 0 < len(data) <= 4 * 1024**2:
        raise ValueError("Formato o tamaño de exportación inválido (máximo 4 MiB).")
    target = scope.require(target)
    doc = AegisDoc()
    records = []
    try:
        for row in _rows(fmt, data.decode("utf-8-sig"), target, scope, doc):
            if len(records) >= 2000 or len(row.asset) > 512:
                raise ValueError("Límite de observaciones o de longitud de activo superado.")
            safe = doc.sanitize(row.excerpt, sensitivity="forensic").sanitized_context
            if row.service and safe != row.excerpt:
                raise ValueError("El registro de servicio contiene datos sensibles.")
            if doc.sanitize(row.asset, preserve_network_addresses=True).redaction_log:
                raise ValueError("El activo contiene información sensible.")
            records.append(replace(row, excerpt=safe))
    except (AttributeError, TypeError, KeyError, RecursionError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Estructura de exportación inválida.") from exc
    if not records:
        raise ValueError("La exportación no contiene registros compatibles.")
    return records
