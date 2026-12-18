"""Consultas sobre observaciones de red y transferencias registradas."""

import re
from pathlib import PureWindowsPath

from src.tools.network_forensics import normalize_domain

from .evidence import _KINDS, _all, _baseline, _basename, _http_stream_reference, _reference, _report_domain
from .intents import _C2_REQUEST, _VERDICT_REQUEST
from .models import CaseAnswer


_TRANSFER_KINDS = {"smb_write", "smb_ack", "smb_read", "http_exchange", "http_request_body", "http_header_exchange", "smb_native"}


def _named_artifact(case, names: list[str], *, contents: bool = False) -> str:
    rows = [(item, fact, PureWindowsPath(fact.value).name) for item, fact in _all(case)
            if fact.kind in ({"http_filename", "smb_filename", "http_path", "disk_path", "service_path"} | _TRANSFER_KINDS)]
    lines = []
    for name in names:
        exact = [row for row in rows if row[2].casefold() == name.casefold()]
        similar = []
        if not exact and name.lower().endswith(".apx"):
            expected = name[:-4] + ".aspx"
            similar = [row for row in rows if row[2].casefold() == expected.casefold()]
        matching = exact or similar
        transfers = [row for row in matching if row[1].kind in _TRANSFER_KINDS]
        if contents and matching:
            actual = matching[0][2]
            if not exact:
                lines.append(f"Coincidencia cercana: {actual}.")
            if any(fact.kind in {"smb_write", "smb_read", "http_request_body"} or
                   (fact.kind == "http_exchange" and "bytes capturados" in fact.reference)
                   for _, fact, _ in transfers):
                lines.append(f"Sí, hay bytes capturados asociados a {actual}.")
            else:
                lines.append(f"{actual}: el nombre está presente. El contenido del archivo no se pudo verificar.")
            if any(fact.kind == "smb_ack" for _, fact, _ in transfers):
                lines.append("El servidor SMB2 confirmó la escritura indicada abajo.")
            lines.append("Un cuerpo de respuesta HTTP describe la respuesta del servidor y puede diferir del archivo en disco.")
            for item, fact, _ in (transfers or matching)[:8]:
                lines.append(f"- {_reference(item, fact)}")
            frames = sorted({int(number) for _, fact, _ in matching
                             for number in re.findall(r"\b(?:paquete|trama) ([0-9]+)\b", fact.reference)})[:8]
            if frames:
                lines.append("Filtro Wireshark: " + " || ".join(f"frame.number == {frame}" for frame in frames))
            continue
        if exact:
            lines.append(f"{name} · Nombre observado. Su aparición no confirma ejecución.")
        elif similar:
            lines.append(f"No se observó {name} con esa grafía. Coincidencia cercana: {similar[0][2]}.")
        else:
            lines.append(f"No observable en la evidencia actual: {name}.")
        for item, fact, _ in matching[:6]:
            lines.append(f"- {fact.value} · {_reference(item, fact)}")
    return "\n".join(lines)


def _packet(reference: str) -> int | None:
    match = re.search(r"\b(?:paquetes?|tramas?) (\d+)", reference)
    return int(match[1]) if match else None


def _smb_inventory(case, artifacts: list[str], before_http: bool) -> str:
    lines = []
    for item in case:
        if item.source != "network":
            continue
        anchors = [_packet(fact.reference) for fact in item.observations if fact.kind == "http_path"
                   and (not artifacts or _basename(fact.value) in artifacts)]
        cutoff = min((number for number in anchors if number is not None), default=None) if before_http else None
        if before_http and cutoff is None:
            lines.append(f"{item.name}: no se verificó la solicitud HTTP de referencia para ordenar los eventos.")
            continue
        rows = [(number, fact) for fact in item.observations if fact.kind in {"unc_path", "smb_filename"}
                and (number := _packet(fact.reference)) is not None and (cutoff is None or number < cutoff)]
        if not rows:
            continue
        lines.append(f"SMB2 en {item.name}" + (f" antes de la solicitud HTTP del paquete {cutoff}." if cutoff else "."))
        for kind, label in (("unc_path", "Rutas UNC (Tree Connect)"), ("smb_filename", "Nombres en solicitudes CREATE")):
            lines.append(label)
            entries = sorted((row for row in rows if row[1].kind == kind), key=lambda row: row[0])
            lines.extend(f"- {fact.value} · paquete {number}" for number, fact in entries[:12])
            if not entries:
                lines.append("Sin observaciones para este tipo.")
    return "\n".join(lines) or "No se observaron rutas UNC ni solicitudes de archivo SMB2 en la evidencia seleccionada."


def _transfer_status(case, artifacts: list[str]) -> str:
    lines = []
    for name in artifacts:
        matches = [(item, fact) for item, fact in _all(case) if _basename(fact.value) == name]
        confirmed = [(item, fact) for item, fact in matches if fact.kind == "smb_ack"]
        frames = [(item, fact) for item, fact in matches if fact.kind == "http_exchange"]
        declared = [(item, fact) for item, fact in matches if fact.kind == "smb_write"]
        lines.append(f"{name}: escritura SMB2 confirmada por el servidor." if confirmed else
                     f"{name}: no se verificó una escritura SMB2 confirmada por el servidor.")
        preferred = [pair for pair in confirmed if "tcp.stream" in pair[1].reference] or confirmed or declared
        lines.extend(f"- {_reference(item, fact)}" for item, fact in preferred[:4])
        for item, fact in frames[:4]:
            verb = re.search(r"\bHTTP ([A-Z]+) / (\d{3})\b", fact.reference)
            if verb:
                lines.append(f"- HTTP {verb[1]} {fact.value} → {verb[2]} · {_reference(item, fact)}")
            else:
                lines.append(f"- Intercambio HTTP para {fact.value} · {_reference(item, fact)}")
        if not frames:
            lines.extend(f"- Solicitud HTTP {fact.value} · {_reference(item, fact)}"
                         for item, fact in matches if fact.kind == "http_path")
        lines.append("La evidencia de red disponible no confirma la ejecución del código ni de una shell.")
    return "\n".join(lines)


def _network_comparison(case) -> str:
    pairs = [(item, fact) for item, fact in _all(case) if item.source == "network"]
    baseline = {}
    for item, fact in pairs:
        value = normalize_domain(fact.value) if fact.kind in _KINDS["domains"] else None
        if value and _baseline(value):
            baseline.setdefault((fact.kind, value), (item, fact))
    lines = ["Tráfico compatible con actividad rutinaria del sistema"]
    lines.extend(f"- {label} {fact.value} · {_reference(item, fact)}"
                 for (kind, _), (item, fact) in list(baseline.items())[:9]
                 if (label := {"domain": "DNS", "tls_sni": "TLS/SNI", "http_host": "HTTP"}.get(kind)))
    if not baseline:
        lines.append("No se identificaron dominios de la línea base en esta captura.")
    lines.append("\nActividad anómala o asociada al incidente")
    labels = {"scan_source": "Barrido de puertos TCP SYN", "http_tool": "Identificador de herramienta HTTP",
              "unc_path": "Acceso SMB2 solicitado", "smb_ack": "Escritura SMB2 confirmada",
              "http_exchange": "Solicitud HTTP al archivo", "callback_port": "Conexión de retorno candidata"}
    scripts = {_basename(fact.value) for _, fact in pairs if fact.kind == "smb_ack"
               and fact.value.lower().endswith((".aspx", ".php", ".jsp", ".ashx"))}
    for kind, label in labels.items():
        relevant = [(item, fact) for item, fact in pairs if fact.kind == kind
                    and (kind != "http_exchange" or _basename(fact.value) in scripts)
                    and (kind != "smb_ack" or not scripts or _basename(fact.value) in scripts)]
        lines.extend(f"- {label}: {fact.value} · {_reference(item, fact)}" for item, fact in relevant[:2])
    if len(lines) == 2 or not any(fact.kind in labels for _, fact in pairs):
        lines.append("Sin señales de incidente entre los hallazgos extraídos.")
    lines.append("La clasificación de línea base es contextual. Una conexión posterior se considera una correlación.")
    return "\n".join(lines)


_PAYLOAD_SUFFIX = re.compile(r"\.(?:exe|dll|bin|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|msi|aspx)(?:$|[?#])", re.I)
_LOLBIN_NAME = re.compile(r"\b(?:powershell|cmd|wscript|cscript|rundll32|regsvr32|mshta|certutil|bitsadmin|msiexec|installutil|msbuild)\.exe\b", re.I)


def _network_artifact_answer(case, intent, filenames, focus_pid):
    pe_time = re.search(r"\b(?:compile timestamp|compilation timestamp|creation time|cabecera pe|time.?date.?stamp|fecha de (?:compilacion|creacion))\b", intent)
    associated = bool(re.search(r"\basociad[ao] (?:a|con) (?:esa|la|esta) url\b", intent))
    ip = (re.search(r"\bips?\b", intent) or associated
          or (re.search(r"\bconexion\b", intent) and re.search(r"\b(?:malware|descarga|url)\b", intent)))
    url = re.search(r"\b(?:urls?|descargo|descargad[oa]s?|descarga|primera etapa)\b", intent)
    if ip and re.search(r"\b(?:que|cual(?:es)?) (?:fue la |es la )?(?:direccion )?ips?\b", intent):
        url = None
    domain = re.search(r"\b(?:dominios?|fqdn)\b", intent)
    digest = re.search(r"\bsha-?256\b", intent)
    dropped = re.search(r"\b(?:dropped|soltad[oa]s?|archivos? (?:depositados?|creados?))\b", intent)
    lolbin = re.search(r"\b(?:lolbins?|ejecucion sigilosa)\b", intent)
    full_path = bool(re.search(r"\b(?:full path|ruta completa|ruta absoluta)\b", intent))
    payload = re.search(r"\b(?:payloads?|scripts?)\b", intent)
    if digest and re.search(r"\b(?:ejecutables?|binarios?|segunda etapa|carga secundaria|pe)\b", intent):
        payload = True
    if not (pe_time or ip or url or digest or dropped or lolbin) and (
        _C2_REQUEST.search(intent) or re.search(r"\b(?:familia|family)\b", intent) or _VERDICT_REQUEST.search(intent)
    ):
        return None
    if ip and not url and re.search(r"\b(?:barrido|escaneo|reconocimiento)\b", intent):
        return None
    if not (pe_time or ip or url or domain or dropped or lolbin or payload):
        return None
    observed = _all(case)
    keys = {name.casefold() for name in filenames if not name.lower().endswith((".pcap", ".pcapng", ".json", ".mem", ".vmem"))}
    keys.update(re.findall(r"\b[\w-]+\.(?:txt|jpe?g|png|dat)\b", intent))
    paths = [(item, fact) for item, fact in observed if fact.kind in {
        "http_filename", "smb_filename", "http_path", "http_exchange", "http_header_exchange",
        "sample_path", "sample_url", "command_line", "smb_ack", "smb_write",
    }]
    paths.sort(key=lambda pair: (not any(key in pair[1].value.casefold() for key in keys),
                                 not bool(_PAYLOAD_SUFFIX.search(pair[1].value))))

    def cited(rows, limit=6):
        return [f"- {fact.value} · {_reference(item, fact)}" for item, fact in rows[:limit]]

    body_targets = {(id(item), fact.value) for item, fact in observed if fact.kind == "http_body_review"
                    and any(key in fact.value.casefold() for key in keys)}

    def http_evidence(kind):
        rows = [(item, fact) for item, fact in observed if fact.kind == kind]
        if body_targets:
            rows = [(item, fact) for item, fact in rows
                    if (id(item), fact.value if kind == "http_body_review" else fact.reference.partition(" · ")[0])
                    in body_targets]
        rows.sort(key=lambda row: (
            kind == "http_lolbin" and full_path and not re.match(r"^[A-Za-z]:[\\/]", row[1].value),
            not any(key in (row[1].value + " " + row[1].reference).casefold() for key in keys),
        ))
        return [f"- {fact.value} · {_http_stream_reference(item, fact)}" for item, fact in rows[:6]]

    kind = ("http_pe_timestamp" if pe_time else "http_lolbin" if lolbin else
            "http_drop_candidate" if dropped else "http_pe_sha256" if digest and payload else None)
    checks = []
    reviewed = http_evidence("http_body_review") if kind else []
    if kind and (extracted := http_evidence(kind)):
        leads = {
            "http_pe_timestamp": "TimeDateStamp declarado en la cabecera del PE recuperado. No acredita la fecha real de compilación.",
            "http_pe_sha256": "SHA-256 de bytes de PE validados en cuerpos HTTP. La referencia indica si se delimitó un rango embebido.",
            "http_lolbin": "Rutas y nombres de posibles LOLBins observados en los cuerpos HTTP. Su ejecución no está verificada.",
            "http_drop_candidate": "Posibles archivos escritos, inferidos de argumentos literales del script. La escritura requiere corroboración en el host.",
        }
        if kind == "http_lolbin" and full_path and not any(re.match(r"^- [A-Za-z]:[\\/]", line) for line in extracted):
            leads[kind] = "Se recuperaron nombres de LOLBins. La inspección no reveló una ruta completa."
        return CaseAnswer("\n".join([leads[kind], *extracted, "", "Cuerpos HTTP revisados", *reviewed]), "field", focus_pid)
    if reviewed:
        missing = {
            "http_pe_timestamp": "No se obtuvo una cabecera PE válida con TimeDateStamp legible.",
            "http_pe_sha256": "No se validó un PE completo en los bytes disponibles ni en los literales decodificados.",
            "http_lolbin": "No apareció un nombre o ruta literal de LOLBin en la inspección estática disponible.",
            "http_drop_candidate": "No apareció un nombre de archivo como argumento literal de escritura.",
        }
        checks = [missing[kind], "Cuerpos HTTP revisados", *reviewed]
        if not any(item.source == "sample" for item in case):
            return CaseAnswer("\n".join(checks), "field", focus_pid)

    if pe_time:
        samples = [item for item in case if item.source == "sample" and (not keys or item.name.casefold() in keys)]
        times = [(item, fact) for item in samples for fact in item.observations if fact.kind == "pe_timestamp"]
        if times:
            lines = ["Marca de tiempo declarada en la cabecera PE (UTC). El campo no verifica la fecha de compilación o creación."]
            lines.extend(cited(times))
        else:
            lines = ["No se recuperó TimeDateStamp de una cabecera PE para el ejecutable consultado."]
            lines.extend(f"- {item.name} · SHA-256 {item.sha256}" for item in samples)
            lines.extend(cited(paths))
        return CaseAnswer("\n".join([*checks, *lines]), "field", focus_pid)
    if lolbin:
        matches = [(item, fact) for item, fact in observed if fact.kind in {
            "tool_string", "command_flag", "sample_path", "command_line", "http_path", "http_filename", "smb_filename",
        } and _LOLBIN_NAME.search(fact.value)]
        if full_path:
            matches.sort(key=lambda row: not re.match(r"^[A-Za-z]:[\\/]", row[1].value))
        lines = ["Nombres candidatos de LOLBin observados. Su presencia no verifica que se ejecutaran."] if matches else [
            "No se extrajo un nombre de LOLBin verificable. Inspecciona el script recuperado o el flujo HTTP/SMB citado."]
        lines.extend(cited(matches or paths))
        return CaseAnswer("\n".join([*checks, *lines]), "field", focus_pid)
    if dropped or (payload and (digest or not (url or ip or domain))):
        relevant = [(item, fact) for item, fact in paths
                    if _PAYLOAD_SUFFIX.search(fact.value) or any(key in fact.value.casefold() for key in keys)]
        lines = ["Artefactos observados. Una ruta o petición no confirma una escritura ni una ejecución."]
        if dropped:
            kinds = {"smb_ack": 0, "smb_write": 0, "smb_filename": 1, "http_filename": 1, "sample_path": 1}
            lines.extend(cited(sorted(paths, key=lambda pair: kinds.get(pair[1].kind, 2))))
        else:
            lines.extend(cited(relevant or paths))
        if not paths:
            lines.append("No se recuperaron rutas ni nombres en la evidencia disponible.")
        if digest:
            candidates = keys or {_basename(fact.value.split("?", 1)[0]) for _, fact in relevant}
            samples = [item for item in case if item.source == "sample"
                       and (not candidates or item.name.casefold() in candidates)]
            lines.extend(f"- SHA-256 de la muestra {item.name} · {item.sha256}" for item in samples)
            if not samples:
                lines.append("Para calcular el SHA-256 del archivo completo, recupera el objeto del flujo citado e incorpora la muestra.")
        elif dropped:
            lines.append("Para confirmar archivos escritos por el script, contrasta el objeto recuperado con registros de escritura del host.")
        return CaseAnswer("\n".join([*checks, *lines]), "field", focus_pid)

    if domain and not (ip or url) and re.search(r"\b(?:c2|familia|family|beaconing)\b", intent):
        return None
    groups = {}
    for item, fact in observed:
        if fact.kind in {"http_path", "http_host", "http_peer"}:
            groups.setdefault((id(item), fact.reference), {})[fact.kind] = fact.value
    requests = [(item, fact, groups.get((id(item), fact.reference), {})) for item, fact in paths if fact.kind == "http_path"]
    requests.sort(key=lambda row: (not any(key in row[1].value.casefold() for key in keys),
                                   not bool(_PAYLOAD_SUFFIX.search(row[1].value))))
    lines = []
    if url:
        lines.append("URLs y rutas observadas en la evidencia")
        for item, fact, fields in requests[:8]:
            host = fields.get("http_host", "")
            value = f"http://{host}{fact.value}" if re.fullmatch(r"[a-zA-Z0-9.\-:\[\]]+", host) else fact.value
            peer = f" · destino observado {fields['http_peer']}" if "http_peer" in fields else ""
            lines.append(f"- {value}{peer} · {_reference(item, fact)}")
        lines.extend(cited([(item, fact) for item, fact in paths if fact.kind in {"sample_url", "http_exchange", "http_header_exchange"}]))
        if len(lines) == 1:
            lines.extend(cited([(item, fact) for item, fact in observed if fact.kind in _KINDS["domains"]]))
        if len(lines) == 1:
            lines.append("No se observó una URL ni una ruta en los datos disponibles.")
    if ip:
        lines.append("Direcciones IP observadas")
        if "origen" not in intent and (associated or url or re.search(r"\b(?:conexion|descarga|servidor|destino)\b", intent)):
            for item, fact, fields in requests[:8]:
                if peer := fields.get("http_peer"):
                    lines.append(f"- {peer} · destino de {fact.value} · {_reference(item, fact)}")
        if lines[-1] == "Direcciones IP observadas":
            kinds = {"source_ip"} if "origen" in intent else {"destination_ip", "remote_ip"} if "destino" in intent else _KINDS["ips"]
            lines.extend(cited([(item, fact) for item, fact in observed if fact.kind in kinds]))
            if lines[-1] == "Direcciones IP observadas":
                lines.append("No se observaron direcciones IP para ese alcance.")
            elif associated:
                lines.append("Estas IP figuran en la evidencia. Falta vincularlas con una solicitud HTTP concreta.")
    if domain and not (ip or url):
        lines.append("Dominios observados")
        lines.extend(cited([(item, fact) for item, fact in observed if fact.kind in _KINDS["domains"]
                            and _report_domain(fact.value)]) or ["No se observaron nombres de dominio."])
    return CaseAnswer("\n".join(lines), "field", focus_pid) if lines else None


_NETWORK_EVIDENCE_FIELDS = (
    (r"\b(?:validation|validacion|throwable|patch|parche|correccion)\b", "network_patch"),
    (r"\b(?:cve|identificador.*vulnerab)\b", "network_cve"),
    (r"\b(?:second|segund[oa]|secundari[oa])\b.*\bc2\b|\bc2\b.*\b(?:second|segund[oa]|secundari[oa])\b", "http_artifact_server"),
    (r"\b(?:server|servidor|ip)\b.*\b(?:download|descarga)\b|\b(?:download|descarga)\b.*\b(?:server|servidor|ip)\b", "http_artifact_server"),
    (r"\b(?:java|clase|class)\b.*\bxml\b|\bxml\b.*\b(?:java|clase|class)\b", "http_xml_java_class"),
    (r"\b(?:ejecutable|executable|binario|dropped)\b.*\b(?:shell|dropped|servidor|server|descargad\w*|download\w*)\b|"
     r"\b(?:reverse shell|shell inversa)\b.*\b(?:ejecutable|executable)\b", "http_executable_name"),
    (r"\b(?:port|puerto)\b.*\b(?:service|servicio|exploit\w*|explot\w*|vulnerab\w*)\b|\b(?:servicio|service)\b.*\b(?:port|puerto)\b", "network_service_port"),
    (r"\b(?:service|servicio)\b.*\b(?:vulnerab\w*|exploit\w*|explot\w*|identified|identificado)\b|\bnombre del servicio\b", "network_service"),
    (r"\bc2\b.*\bip\b|\bip\b.*\bc2\b", "network_c2_candidate"),
)
_NETWORK_EVIDENCE_LABELS = {
    "network_service": "Servicio identificado",
    "network_service_port": "Puerto de entrada observado",
    "network_c2_candidate": "IP candidata del canal posterior",
    "http_artifact_server": "IP del servidor de descarga del ejecutable. Su función como C2 queda sin confirmar",
    "http_xml_java_class": "Clase literal declarada en el XML",
    "http_executable_name": "Nombre del ejecutable transferido. Escritura en disco sin verificar",
    "network_followup_peer": "IP observada en una conexión posterior a la transferencia. La relación es temporal",
    "network_cve": "CVE compatible con la secuencia observada",
    "network_patch": "Clase y método de la validación, según el fabricante",
}


def _network_evidence_answer(case, intent, focus_pid):
    if re.search(r"\b(?:sha-?256|time.?date.?stamp|compile timestamp|creation time|ruta completa)\b", intent):
        return None
    observed = _all(case)
    for pattern, kind in _NETWORK_EVIDENCE_FIELDS:
        if re.search(pattern, intent):
            matches = [(item, fact) for item, fact in observed if fact.kind == kind]
            if not matches:
                continue
            return CaseAnswer("\n\n".join(
                f"{fact.value}\n{_NETWORK_EVIDENCE_LABELS[kind]} · {'Inferido' if fact.certainty == 'inferred' else 'Observado'} · {_reference(item, fact)}"
                for item, fact in matches[:6]
            ), "field", focus_pid)
    return None
