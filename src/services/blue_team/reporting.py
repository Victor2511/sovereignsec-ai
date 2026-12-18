"""Composición del informe forense local a partir de las evidencias del caso."""

import json
import re
from collections.abc import Callable
from html import escape
from ipaddress import ip_address
from pathlib import PureWindowsPath

import yaml

from src.tools.dfir_evidence import CaseEvidence
from src.tools.elf_forensics import LABELS as ELF_LABELS
from src.tools.endpoint_image import LABELS as ENDPOINT_LABELS
from src.tools.memory_forensics import REVIEW_LABELS, memory_diagnostics
from src.tools.network_forensics import is_suspicious_domain, normalize_domain

from .evidence import (
    _KINDS,
    _LABELS,
    _PRIVATE,
    _all,
    _baseline,
    _basename,
    _http_stream_reference,
    _key_evidence,
    _overlaps,
    _packing_notes,
    _reference,
    _report_domain,
)
from .network import _NETWORK_EVIDENCE_LABELS, _PAYLOAD_SUFFIX


_CLOCK = {"flow", "process", "network_process", "domain", "http_method", "unc_path", "http_filename",
          "memory_region", "shell_banner", "reverse_port", "callback_port"}


def _md(text: str) -> str:
    return re.sub(r"([\\\[\]\x60*_!~])", r"\\\1", escape(text))


def _incident_actions(observed, scan):
    def values(kinds):
        return list(dict.fromkeys(fact.value for _, fact in observed if fact.kind in kinds))

    artifacts = [PureWindowsPath(path).name for path in values({"smb_write", "smb_filename", "http_filename"})
                 if re.search(r"\.(?:aspx|ashx|php|jsp)$", path, re.I)]
    ports = [value for value in values({"callback_port", "reverse_port"}) if value.isdecimal()]
    names = [name for name in values({"http_tool"}) if re.fullmatch(r"[a-zA-Z0-9._-]{1,40}", name)]
    lines = []
    if scan:
        _, fact = scan
        if re.fullmatch(r"[a-f0-9.:]+", fact.value, re.I):
            lines.extend(("Splunk · conexiones normalizadas del origen observado", "~~~spl",
                          f"search src_ip={json.dumps(fact.value)} | bin _time span=5m | stats dc(dest_port) as puertos by _time src_ip dest_ip | where puertos >= 10",
                          "~~~"))
    if ports:
        values_spl = " OR ".join(f"DestinationPort={port}" for port in ports[:10])
        lines.extend(("Splunk · Sysmon 3, candidatos a conexión de retorno", "~~~spl",
                      f"search EventCode=3 ({values_spl}) | table _time Computer Image ProcessId DestinationIp DestinationPort", "~~~"))
    rules = []
    if artifacts:
        escaped = " OR ".join(f'RelativeTargetName={json.dumps("*" + name)}' for name in artifacts[:10])
        lines.extend(("Splunk · Windows Security 5145, acceso al archivo observado", "~~~spl",
                      f"search EventCode=5145 ({escaped}) | table _time Computer IpAddress ShareName RelativeTargetName", "~~~"))
        rules.append({"title": "Acceso SMB a un archivo de servidor observado en el caso", "status": "experimental",
                      "logsource": {"product": "windows", "service": "security"},
                      "detection": {"selection": {"EventID": 5145, "RelativeTargetName|endswith": artifacts[:10]},
                                    "condition": "selection"}, "level": "medium"})
    if names:
        rules.append({"title": "Identificador de enumeración HTTP observado en el caso", "status": "experimental",
                      "logsource": {"category": "webserver"},
                      "detection": {"selection": {"cs-user-agent|contains": names[:10]}, "condition": "selection"},
                      "level": "medium"})
    if rules:
        lines.extend(("Sigma · reglas del caso, adaptar los campos al colector", "~~~yaml",
                      yaml.safe_dump_all(rules, allow_unicode=True, sort_keys=False).rstrip(), "~~~"))
    return lines, artifacts, ports


_MEMORY_PATH = re.compile(r"\\(?:start menu\\programs\\startup|programdata|users|temp|appdata)\\", re.I)
_SYSTEM_PATH = re.compile(r"\\(?:system32|syswow64|winsxs)\\", re.I)
_ROUTINE_PORTS = {"0", "53", "67", "68", "80", "123", "135", "137", "138", "139", "443", "445", "5353", "5355"}


def _memory_report_rows(item, incident_ports, sample_names):
    rows = {}
    for fact in item.observations:
        if fact.kind != "pid":
            rows.setdefault(fact.reference, []).append(fact)
    groups = {}
    linked_pids = set()

    def rank(facts):
        port = next((f.value.rsplit(":", 1)[-1] for f in facts if f.kind == "socket_peer"), "")
        ports = {port, *(f.value for f in facts if f.kind in {"remote_port", "local_port"})}
        text = " ".join(f.value for f in facts).replace("/", "\\")
        named = any(_basename(f.value) in sample_names for f in facts
                    if f.kind in {"process", "network_process", "disk_path", "service_path"})
        path = bool(_MEMORY_PATH.search(text))
        nonstandard = any(value.isdecimal() and value not in _ROUTINE_PORTS for value in ports
                          if value == port or any(f.kind == "remote_port" and f.value == value for f in facts))
        executable = bool(re.search(r"\.(?:exe|dll|ps1|bat|cmd)\b", text, re.I) and "\\" in text and not _SYSTEM_PATH.search(text))
        return (bool(ports & incident_ports), named, path, nonstandard, executable)

    for facts in rows.values():
        score = rank(facts)
        if any(score) and facts[0].pid:
            linked_pids.add(facts[0].pid)
        plugin = facts[0].reference.partition(",")[0]
        groups.setdefault(plugin, []).append((score, facts))
    for plugin, entries in groups.items():
        entries.sort(key=lambda entry: (*entry[0], entry[1][0].pid in linked_pids), reverse=True)
    return groups


def _report_correlation(case, observed):
    net_ports, samples = {}, {}
    for item in case:
        if item.source == "sample":
            samples.setdefault(_basename(item.name), item)
    for item, fact in observed:
        if item.source != "network":
            continue
        if fact.kind in {"reverse_port", "callback_port", "destination_port"} and fact.value.isdecimal():
            if fact.kind != "destination_port" or fact.value not in _ROUTINE_PORTS:
                if fact.kind != "destination_port" or fact.value not in net_ports:
                    net_ports[fact.value] = (item, fact)
        elif fact.kind == "flow":
            flow = re.search(r"→ \[[^\]]+\]:(\d+) (?:TCP|UDP)\b", fact.value)
            if flow and flow[1] not in _ROUTINE_PORTS:
                net_ports.setdefault(flow[1], (item, fact))
    links = {}
    for item, fact in observed:
        if item.source != "memory":
            continue
        if fact.kind in {"socket_peer", "remote_port", "local_port"}:
            port = fact.value.rsplit(":", 1)[-1]
            if port in net_ports:
                peer = _reference(*net_ports[port])
                key = ("puerto", item.sha256, fact.reference, port)
                priority = 0 if net_ports[port][1].kind in {"reverse_port", "callback_port"} else 2
                links.setdefault(key, (priority,
                                       f"Puerto {port} compartido entre Memoria y Red · {_reference(item, fact)} | {peer}. "
                                       "Coincidencia de puerto, sin identidad de flujo verificada."))
        elif fact.kind in {"process", "network_process", "disk_path", "service_path"}:
            name = _basename(fact.value)
            if sample := samples.get(name):
                key = ("nombre", name)
                links.setdefault(key, (1, f"Nombre {sample.name} en Memoria y Muestra · {_reference(item, fact)} | "
                                       f"Muestra · {sample.name} · SHA-256 {sample.sha256[:12]}…. "
                                       "Coincidencia de nombre, sin identidad binaria verificada."))
    return net_ports, set(samples), [text for _, text in sorted(links.values(), key=lambda link: link[0])]


_HTTP_ARTIFACT_LABELS = {
    "http_pe_sha256": "SHA-256 del PE reconstruido",
    "http_pe_timestamp": "TimeDateStamp declarado (PE)",
    "http_lolbin": "Ruta o nombre de LOLBin",
    "http_drop_candidate": "Archivo candidato a escritura",
}
_BODY_HASH = re.compile(r"\bSHA-256 ([a-f0-9]{64})\b", re.I)


def _http_report_evidence(observed):
    artifacts = [(item, fact) for item, fact in observed if item.source == "network" and fact.kind in _HTTP_ARTIFACT_LABELS]
    bodies = {}
    hosts = {}
    for item, fact in observed:
        if item.source != "network":
            continue
        if fact.kind in {"http_body_review", "http_exchange"} and (match := _BODY_HASH.search(fact.reference)):
            bodies.setdefault((id(item), fact.value, match[1].lower()), (item, fact))
        elif fact.kind in {"http_host", "http_peer", "destination_ip"}:
            if frame := re.match(r"(?:paquetes?|TShark trama) (\d+)\b", fact.reference):
                hosts.setdefault((id(item), frame[1]), {}).setdefault(fact.kind, set()).add(fact.value)
    artifact_bodies = {(id(item), fact.reference.partition(" · ")[0], match[1].lower())
                       for item, fact in artifacts if (match := _BODY_HASH.search(fact.reference))}
    related = {}
    downloads = []
    for (identity, path, digest), (item, fact) in bodies.items():
        if (identity, path, digest) not in artifact_bodies and not _PAYLOAD_SUFFIX.search(path):
            continue
        if not re.search(r"\bHTTP (?:GET / )?2\d\d\b", fact.reference):
            continue
        downloads.append((item, fact))
        if frame := (re.match(r"paquetes? (\d+)\b", fact.reference)
                     or re.search(r"\bsolicitud (\d+)\b", fact.reference)):
            request = {kind: next(iter(values)) for kind, values in hosts.get((identity, frame[1]), {}).items()
                       if len(values) == 1}
            if host := _report_domain(request.get("http_host", "").split(":", 1)[0]):
                if not _baseline(host):
                    related.setdefault(host, (item, fact))
            address = request.get("http_peer") or request.get("destination_ip")
            if address:
                try:
                    related.setdefault(str(ip_address(address)), (item, fact))
                except ValueError:
                    pass
    return artifacts, bodies, downloads, related


def _http_host_hunts(artifacts, ips, domains):
    lines, rules = [], []
    for kind, event, field, label in (
        ("http_lolbin", 1, "Image", "Creación de proceso con un LOLBin referenciado en el cuerpo HTTP"),
        ("http_drop_candidate", 11, "TargetFilename", "Creación de un archivo candidato del script HTTP"),
    ):
        names = list(dict.fromkeys(_basename(fact.value) for _, fact in artifacts if fact.kind == kind
                                   and re.fullmatch(r"[\w.-]{1,160}", _basename(fact.value))))[:12]
        if not names:
            continue
        clauses = " OR ".join(f"{field}={json.dumps('*' + name)}" for name in names)
        lines.extend((f"Splunk · Sysmon EventCode={event} · {label}", "~~~spl",
                      f"search EventCode={event} ({clauses})", "~~~"))
        suffixes = ["\\" + name for name in names]
        if kind == "http_drop_candidate":
            full_paths = {value.casefold() for _, fact in artifacts if fact.kind == kind
                          and (value := fact.value.replace("/", "\\"))
                          and re.fullmatch(r"[A-Za-z]:\\[\w .\\-]{1,250}", value)}
            suffixes = list(dict.fromkeys(path[2:] for path in sorted(full_paths) if _basename(path) in names))
            suffixes.extend("\\" + name for name in names if not any(_basename(path) == name for path in suffixes))
        rules.append({"title": label, "status": "experimental",
                      "logsource": {"product": "windows", "service": "sysmon"},
                      "detection": {"selection": {"EventID": event, f"{field}|endswith": suffixes},
                                    "condition": "selection"}, "level": "medium"})
    for values, event, field in ((ips, 3, "DestinationIp"), (domains, 22, "QueryName")):
        if values:
            clauses = " OR ".join(f"{field}={json.dumps(value)}" for value in values[:12])
            lines.extend((f"Splunk · Sysmon EventCode={event} · pivote del flujo HTTP", "~~~spl",
                          f"search EventCode={event} ({clauses})", "~~~"))
    if rules:
        lines.extend(("Sigma · pivotes de host derivados de la captura", "~~~yaml",
                      yaml.safe_dump_all(rules, allow_unicode=True, sort_keys=False, explicit_start=True).rstrip(), "~~~"))
    return lines


def compose_report(
    case: tuple[CaseEvidence, ...],
    *,
    build_detection_artifacts: Callable[[set[str], tuple[str, ...]], dict[str, str]],
) -> str:
    observed = _all(case)
    sample_labels = {
        **ENDPOINT_LABELS,
        **ELF_LABELS,
        "mail_sender": "Remitente declarado", "mail_sender_domain": "Dominio de From",
        "mail_sender_address": "Dirección declarada en From",
        "sample_member": "Miembro recuperado", "sample_embedded_sha256": "SHA-256 de carga recuperada",
        "malware_family": "Familia candidata", "sample_actor": "Actor según inteligencia externa",
        "sample_c2_intel": "FQDN de C2 según inteligencia externa",
        "memory_domain_literal": "Cadena en memoria sin conexión confirmada",
        "sample_first_written": "Primera escritura según inteligencia externa",
        "sample_account": "Cuenta candidata",
        "sample_task": "Nombre o plantilla de tarea", "sample_console_string": "Texto estático de consola",
        "sample_driver": "Controlador mencionado",
        "sample_driver_intel": "Controlador documentado por inteligencia",
    }
    sample_signals = [(item, fact) for kind in sample_labels for item, fact in observed if fact.kind == kind]
    sample_hashes = list(dict.fromkeys(fact.value for _, fact in observed
                       if fact.kind == "sample_embedded_sha256"
                       and re.fullmatch(r"[a-f0-9]{64}", fact.value)))
    tasks = list(dict.fromkeys(fact.value for _, fact in sample_signals if fact.kind == "sample_task"))
    http_artifacts, http_bodies, http_downloads, http_infra = _http_report_evidence(observed)
    infra_domains = [value for value in http_infra if _report_domain(value)]
    infra_ips = [value for value in http_infra if value not in infra_domains]
    http_hashes = list(dict.fromkeys(fact.value.lower() for _, fact in http_artifacts
                                    if fact.kind == "http_pe_sha256" and re.fullmatch(r"[a-fA-F0-9]{64}", fact.value)))
    complete_body_hashes = [digest for (_, _, digest), (_, fact) in http_bodies.items()
                            if not re.search(r"incompleta|rango parcial", fact.reference, re.I)]
    http_paths = list(dict.fromkeys([*(fact.value for _, fact in http_downloads),
                                    *(path for _, path, _ in http_bodies)]))
    lolbin_names = {_basename(fact.value) for _, fact in http_artifacts if fact.kind == "http_lolbin"}
    candidate_writes = any(fact.kind == "http_drop_candidate" for _, fact in http_artifacts)
    overlaps = _overlaps(case)
    net_ports, sample_names, links = _report_correlation(case, observed)
    incident_ports = {port for port, (_, fact) in net_ports.items() if fact.kind in {"reverse_port", "callback_port"}}
    memory_rows = {id(item): _memory_report_rows(item, incident_ports, sample_names)
                   for item in case if item.source == "memory"}
    ranked_memory = [(score, item, facts) for item in case if item.source == "memory"
                     for entries in memory_rows[id(item)].values() for score, facts in entries[:2] if any(score)]
    memory_signals = [(item, facts) for _, item, facts in sorted(ranked_memory, key=lambda row: row[0], reverse=True)]
    def memory_line(item, facts):
        values = " · ".join(f"{fact.kind} {_md(fact.value)} ({'Observado' if fact.certainty == 'observed' else 'Inferido'})"
                            for fact in facts)
        return f"{values} · {_md(_reference(item, facts[0]))}"

    signal_kinds = {"scan_source", "http_tool", "unc_path", "smb_ack", "smb_write", "callback_port", "reverse_port",
                    "shell_banner", "http_filename"}
    dated_signals = [(item, fact) for item, fact in observed if fact.timestamp and fact.kind in signal_kinds]
    dated_signals.extend((item, fact) for item, fact in http_downloads if fact.timestamp)
    dated_signals.extend((item, fact) for item, facts in memory_signals
                         if (fact := next((row for row in facts if row.timestamp), None)))
    timed = sorted(
        dated_signals or [(item, fact) for item, fact in observed if fact.timestamp and fact.kind in _CLOCK
                          and not (fact.kind in _KINDS["domains"] and _baseline(fact.value.lower().rstrip(".")))],
        key=lambda pair: pair[1].timestamp or "",
    )
    baseline_domains = list(dict.fromkeys(
        domain for item, fact in observed if item.source == "network" and fact.kind in _KINDS["domains"]
        and (domain := normalize_domain(fact.value)) and _baseline(domain)
    ))[:10]
    lines = [
        "# Informe forense Blue Team", "", "## 1. Resumen ejecutivo y línea de tiempo", "",
        f"Archivos incorporados: {len(case)}. Observaciones conservadas: {len(observed)}.",
        "El alcance corresponde a los archivos aportados. El estado de compromiso requiere corroboración.",
        "",
    ]
    findings = list(dict.fromkeys(finding["title"] for item in case for finding in item.findings))
    if findings:
        lines.append("Señales para triaje: " + _md(", ".join(findings)) + ".")
    if overlaps:
        lines.append(f"Se correlacionaron {len(overlaps)} valores idénticos en fuentes distintas.")
    network_evidence_rows = [(item, fact) for item, fact in observed if fact.kind in _NETWORK_EVIDENCE_LABELS]
    if network_evidence_rows:
        lines.extend(("", "### Servicios, transferencias y actividad de red"))
        lines.extend(f"- {_NETWORK_EVIDENCE_LABELS[fact.kind]} · {_md(fact.value)} · "
                     f"{'Inferido' if fact.certainty == 'inferred' else 'Observado'} · {_md(_reference(item, fact))}"
                     for item, fact in network_evidence_rows)
    if http_artifacts:
        lines.extend(("", "### Artefactos y cargas extraídas de red"))
        for item, fact in http_artifacts:
            certainty = "Observado" if fact.certainty == "observed" else "Inferido"
            lines.append(f"- {_HTTP_ARTIFACT_LABELS[fact.kind]} · {_md(fact.value)} · {certainty} · {_md(_http_stream_reference(item, fact))}")
    if sample_signals:
        heading = "### Análisis estático de muestras ELF" if all(f.kind in ELF_LABELS for _, f in sample_signals) else "### Correo, adjuntos y cargas recuperadas"
        lines.extend(("", heading))
        for item, fact in sample_signals[:48]:
            certainty = "Observado" if fact.certainty == "observed" else "Inferido"
            lines.append(f"- {sample_labels[fact.kind]} · {_md(fact.value)} · {certainty} · {_md(_reference(item, fact))}")
        lines.append("La extracción estática conserva la procedencia de los bytes. Las escrituras, las tareas registradas y el impacto requieren telemetría.")
    review = [(item, fact) for item, fact in observed if item.source == "memory" and fact.kind in REVIEW_LABELS]
    if review:
        lines.extend(("", "### Memoria · estructuras del kernel y procesos"))
        for item, fact in review[:48]:
            status = "Inferido" if fact.certainty == "inferred" else "Observado"
            lines.append(f"- {REVIEW_LABELS[fact.kind]} · {_md(fact.value)} · {status} · {_md(_reference(item, fact))}")
        if any(f.kind == "hidden_process" for _, f in review):
            lines.append("Contrasta los procesos fuera de la lista activa con registros de creación y salida. "
                         "Comprueba las regiones privadas ejecutables antes de atribuir inyección o manipulación del kernel.")
    if memory_signals:
        lines.extend(("", "### Evidencia de memoria destacada"))
        lines.extend(f"- {memory_line(item, facts)}" for item, facts in memory_signals[:8])
    if links:
        lines.extend(f"- Inferido por correlación · {_md(link)}" for link in links[:3])
    for item, fact in ((item, fact) for item, fact in observed if fact.kind in {"reverse_port", "callback_port"}):
        lines.append(f"- Conexión candidata al puerto {_md(fact.value)} · Inferido por correlación · {_md(_reference(item, fact))}.")
        break
    lines.extend(("", "### Cronología de interés" if dated_signals else "### Cronología disponible"))
    for item, fact in timed[:30]:
        certainty = "Observado" if fact.certainty == "observed" else "Inferido"
        lines.append(f"- {fact.timestamp} · {_md(fact.value)} · {certainty} · {_md(_reference(item, fact))}")
    if not timed:
        lines.append("Sin marcas temporales verificables. Las referencias conservan el orden de paquetes o filas.")
    elif len(timed) > 30:
        lines.append(f"Se muestran los primeros 30 eventos fechados de {len(timed)} observaciones.")
    if baseline_domains:
        lines.extend(("", "### Tráfico compatible con la actividad rutinaria del sistema",
                      _md(", ".join(baseline_domains)) + ". Dominios de actualización, conectividad o certificados."))

    lines.extend(("", "## 2. Hallazgos técnicos por fuente", ""))
    for source, label in _LABELS.items():
        lines.append(f"### {label}")
        files = [item for item in case if item.source == source]
        if not files:
            lines.append("Sin archivos aportados para esta fuente.")
        for item in files:
            lines.append(f"- **{_md(item.name)}** · SHA-256 {item.sha256} · {item.size} bytes.")
            if item.source == "memory" and item.disk_backed and not item.observations:
                lines.append("  - **Análisis de memoria sin observaciones.**")
                lines.extend(f"    - {note}" for note in memory_diagnostics(item))
            for finding in item.findings:
                lines.append(f"  - {_md(finding['title'])} · {_md(finding['evidence_sanitized'])}")
            if source == "memory":
                for plugin, entries in memory_rows[id(item)].items():
                    lines.append(f"  - **{_md(plugin)}** · {len(entries)} filas con observaciones")
                    lines.extend(f"    - {memory_line(item, facts)}" for _, facts in entries[:8])
                    if len(entries) > 8:
                        lines.append(f"    - {len(entries) - 8} filas adicionales en el inventario del caso.")
                continue
            inventory = {"flow", "destination_port", "pe_import", "source_ip", "destination_ip", "pid"}
            priority = [fact for source_item, fact in _key_evidence((item,))]
            if source == "network":
                priority = [fact for source_item, fact in http_artifacts if source_item is item] + priority
            if source == "sample":
                priority = [fact for source_item, fact in sample_signals if source_item is item] + priority
                for kind in ("pe_entry_point", "pe_entry_section", "unpacked_sha256", "packer_marker",
                             "pe_section", "runtime_marker", "sample_capability", "sample_url", "domain"):
                    priority.extend([fact for fact in item.observations if fact.kind == kind][:3])
            ordered = list(dict.fromkeys([*priority, *sorted(item.observations, key=lambda fact: fact.kind in inventory)]))
            for fact in ordered[:32]:
                certainty = "Observado" if fact.certainty == "observed" else "Inferido"
                lines.append(f"  - {_md(fact.kind)} · {_md(fact.value)} · {_md(fact.reference)} · {certainty}")
            if len(ordered) > 32:
                lines.append(f"  - {len(ordered) - 32} observaciones adicionales disponibles en modo campo.")
        lines.append("")

    lines.extend(("## 3. Correlación multifuente", ""))
    for group, value, sources in overlaps[:20]:
        refs = " | ".join(_reference(item, fact) for item, fact in sources.values())
        lines.append(f"- **Inferido por correlación** · {group} {_md(value)} se repite en {_md(refs)}.")
    lines.extend(f"- **Inferido por correlación** · {_md(link)}" for link in links[:20])
    for endpoint, (item, fact) in list(http_infra.items())[:12]:
        lines.append(f"- Servidor asociado a la solicitud de {_md(fact.value)} · {_md(endpoint)} · {_md(_http_stream_reference(item, fact))}.")
    if not overlaps and not links:
        lines.append("Sin coincidencias exactas de IP, dominio o socket entre fuentes distintas.")
    lines.append("Una coincidencia por sí sola carece de evidencia de causalidad o autoría.")

    lines.extend(("", "## 4. Marcos de trabajo", "", "### MITRE ATT&CK"))
    if tasks:
        lines.append("- [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) "
                     "· Compatible con las cadenas de creación recuperadas. Registro de tareas en el host pendiente de validar.")
    packing = next(((item, fact) for item, fact in observed if fact.kind == "packer"), None)
    scan = next(((item, fact) for item, fact in observed if fact.kind == "scan_source"), None)
    if scan:
        lines.append(f"- Discovery · [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) "
                     f"· Compatible con el barrido observado en {_md(_reference(*scan))}.")
    if packing:
        lines.append(f"- Stealth · [T1027.002 Software Packing](https://attack.mitre.org/techniques/T1027/002/) "
                     f"· Inferencia basada en secciones del PE: {_md(_reference(*packing))}.")
    http_techniques = []
    for applicable, identifier, label, detail in (
        (bool(http_downloads), "T1105", "Ingress Tool Transfer", "transferencia de contenido por una respuesta HTTP observada"),
        ("powershell.exe" in lolbin_names, "T1059.001", "PowerShell", "uso de PowerShell según la referencia recuperada del script"),
        (bool(lolbin_names & {"regsvcs.exe", "regasm.exe"}), "T1218.009", "Regsvcs/Regasm",
         "ejecución mediante RegSvcs o RegAsm según la referencia estática"),
    ):
        if applicable:
            http_techniques.append(identifier)
            lines.append(f"- [{identifier} {label}](https://attack.mitre.org/techniques/{identifier.replace('.', '/')}/) "
                         f"· Compatible con {detail}. La ejecución en el host queda sin verificar.")
    if candidate_writes:
        lines.append("- Argumentos de escritura compatibles con preparación de archivos. Falta corroboración de escritura en el host.")
    if not (scan or packing or http_techniques or candidate_writes):
        lines.append("Sin técnicas respaldadas por las observaciones disponibles.")
    lines.extend(("", "### Cyber Kill Chain"))
    if scan:
        lines.append("- Reconnaissance · Posible según barrido; momento respecto a un compromiso desconocido.")
    if http_downloads:
        lines.append("- Delivery · Compatible con entrega por HTTP según los cuerpos recuperados.")
    if lolbin_names or candidate_writes:
        lines.append("- Installation · Hipótesis para corroborar con telemetría de ejecución y escritura del host.")
    if not (scan or http_downloads or lolbin_names or candidate_writes):
        lines.append("- Sin fases atribuibles con la evidencia actual.")
    lines.extend(("", "### Diamond Model", "- Adversary · Sin atribución verificada.",
                  "- Capability · " + ("Referencias estáticas a intérpretes o utilidades de Windows." if lolbin_names else
                                      "Sondeo de puertos observado." if scan else "Sin capacidad ejecutada verificada."),
                  "- Infrastructure · " + (_md(", ".join(list(http_infra)[:12])) + ". Asociados a solicitudes HTTP observadas." if http_infra
                                            else "IP o dominios compartidos entre fuentes; véase correlación." if overlaps
                                            else "Sin infraestructura atribuida al incidente."),
                  "- Victim · Identidad y alcance sin validar.", "", "### Pyramid of Pain"))
    for label, kinds in (
        ("Hashes", {"md5", "sha1", "sha256"}), ("IP", _KINDS["ips"]), ("Dominios", _KINDS["domains"] | {"linux_c2_domain"}),
        ("Artefactos de host y red", {"unc_path", "service_path", "http_path", "mutex", "linux_shell_init", "linux_user_copy"}),
        ("Herramientas candidatas", {"http_user_agent", "packer"}),
    ):
        values = [fact.value for _, fact in observed if fact.kind in kinds and not _PRIVATE.search(fact.value)]
        limit = 4
        if label == "Hashes":
            values = [*http_hashes, *sample_hashes, *(key[2] for key in http_bodies), *values]
            limit = 12
        if label == "Artefactos de host y red":
            paths = [fact.value for _, fact in http_artifacts if fact.kind == "http_drop_candidate"
                     or (fact.kind == "http_lolbin" and re.match(r"^[A-Za-z]:[\\/]", fact.value))]
            values = [*paths, *http_paths, *values]
            limit = 16
        if label == "Dominios":
            values = [domain for value in values if (domain := _report_domain(value)) and not _baseline(domain)]
        lines.append(f"- {label} · {_md(', '.join(list(dict.fromkeys(values))[:limit])) if values else 'Sin valores observables.'}")
    behaviors = [value for applicable, value in ((scan, "Barrido de puertos compatible con T1046"),
                                                (packing, "Empaquetado compatible con T1027.002")) if applicable]
    behaviors.extend(f"Evidencia compatible con {technique}" for technique in http_techniques)
    if tasks:
        behaviors.append("Cadenas de creación de tareas compatibles con T1053.005")
    lines.append("- TTP · " + (". ".join(behaviors) + ". Atribución sin confirmar." if behaviors
                               else "Sin técnicas respaldadas por la evidencia disponible."))

    lines.extend(("", "## 5. Detección y threat hunting", ""))
    domains = list(dict.fromkeys(
        domain for item, fact in observed if item.source == "network" and fact.kind in _KINDS["domains"]
        and (domain := normalize_domain(fact.value))
    ))
    reference_domains = {value for group, value, _ in overlaps if group == "dominio"}
    domains = [domain for domain in domains
               if not _baseline(domain) and (is_suspicious_domain(domain) or domain in reference_domains)][:10]
    embedded_domains = [f.value for _, f in observed if f.kind == "linux_c2_domain" and _report_domain(f.value)]
    domains = list(dict.fromkeys([*domains, *embedded_domains]))[:16]
    if embedded_domains:
        lines.append("Contrasta los dominios del ELF con consultas DNS del host y con el proceso propietario de la conexión.")
    direct_hashes = [item.sha256 for item in case if item.source == "sample"
                     and not any(fact.kind == "sample_member" for fact in item.observations)]
    member_pes = [fact.reference.split(" · ", 1)[0].removeprefix("Miembro SHA-256 ")
                  for _, fact in observed if fact.kind == "file_type" and fact.value == "PE"
                  and fact.reference.startswith("Miembro SHA-256 ")]
    hashes = list(dict.fromkeys([*sample_hashes, *member_pes, *direct_hashes]))[:12]
    network_hashes = list(dict.fromkeys(http_hashes or complete_body_hashes))[:12]
    if domains:
        queries = " OR ".join(f"query={json.dumps(domain)}" for domain in domains)
        lines.extend(("Splunk, para un índice con el campo DNS query:", "~~~spl", f"search {queries}", "~~~"))
    if hashes:
        queries = " OR ".join(f'Hashes="*SHA256={digest}*"' for digest in hashes)
        lines.extend(("Splunk y Sysmon Event ID 1, si el campo Hashes está habilitado:", "~~~spl",
                      f"search EventCode=1 ({queries})", "~~~"))
        conditions = " or ".join(f'hash.sha256(0, filesize) == "{digest}"' for digest in hashes)
        lines.extend(("YARA · coincidencia exacta con la muestra del caso", "~~~yara", 'import "hash"',
                      f"rule SovereignSec_Case_Sample {{ condition: {conditions} }}", "~~~"))
    if tasks:
        task_filters = ["*\\" + (re.sub(r"%\w+", "*", name) if "%" in name else name) for name in tasks[:12]]
        matches = " OR ".join(f"TaskName={json.dumps(name)}" for name in task_filters)
        lines.extend(("Splunk y Windows Security 4698 · Tareas registradas", "~~~spl",
                      f"search EventCode=4698 ({matches})", "~~~"))
    first_written = [_basename(fact.value) for _, fact in sample_signals if fact.kind == "sample_first_written"]
    if created := list(dict.fromkeys(name for name in first_written if re.fullmatch(r"[\w.-]+", name))):
        matches = " OR ".join(f"TargetFilename={json.dumps('*' + name)}" for name in created[:12])
        lines.extend(("Splunk y Sysmon Event ID 11 · Archivos descritos por inteligencia cotejada", "~~~spl",
                      f"search EventCode=11 ({matches})", "~~~"))
    drivers = list(dict.fromkeys(fact.value for _, fact in sample_signals if fact.kind == "sample_driver"))
    if drivers:
        matches = " OR ".join(f"ImageLoaded={json.dumps('*' + name)}" for name in drivers[:12])
        lines.extend(("Splunk y Sysmon Event ID 6 · Nombres de driver para corroboración", "~~~spl",
                      f"search EventCode=6 ({matches})", "~~~"))
    if network_hashes:
        conditions = " or ".join(f'hash.sha256(0, filesize) == "{digest}"' for digest in network_hashes)
        label = "PE reconstruido" if http_hashes else "cuerpo HTTP completo"
        lines.extend((f"YARA · coincidencia exacta con bytes de {label}", "~~~yara", 'import "hash"',
                      f"rule SovereignSec_HTTP_Artifact {{ condition: {conditions} }}", "~~~"))
    http_hunts = _http_host_hunts(http_artifacts, infra_ips, infra_domains)
    lines.extend(http_hunts)
    if scan:
        lines.append("SIEM/NDR: pivota en conexiones por origen y destino y valida el número de puertos distintos.")
    incident_lines, incident_files, incident_ports = _incident_actions(observed, scan)
    lines.extend(incident_lines)
    finding_ids = {finding["id"] for item in case for finding in item.findings}
    suspicious = tuple(domain for domain in domains if is_suspicious_domain(domain))
    for key, rule in build_detection_artifacts(finding_ids, suspicious).items():
        label, language = ("Sigma para eventos normalizados", "yaml") if key.endswith("yml") else ("YARA para dominios observados", "yara")
        lines.extend(("", label, f"~~~{language}", rule.rstrip(), "~~~"))
    if suspicious:
        lines.extend(("", "Suricata · consultas DNS exactas. Reserva los SID locales antes de incorporar las reglas.", "~~~text"))
        for index, domain in enumerate(suspicious):
            lines.append(
                f'alert dns any any -> any any (msg:"SovereignSec DNS IOC"; dns.query; '
                f'content:"{domain}"; nocase; bsize:{len(domain)}; sid:{9100000 + index}; rev:1;)'
            )
        lines.append("~~~")
    if network_evidence_rows:
        lines.append("Correlaciona en NDR y registros del servicio las sesiones observadas con las descargas y conexiones posteriores. "
                     "En EDR, comprueba la creación de los archivos y la actividad del proceso asociado.")
    if not any((domains, hashes, network_hashes, scan, incident_lines, http_hunts, network_evidence_rows)):
        lines.append("Sin indicadores para una consulta específica. Amplía las fuentes antes de definir reglas.")
    lines.extend(("", "## 6. Contención, erradicación y remediación", "",
                  "1. Preserva originales y exportaciones, verifica sus SHA-256 y documenta la cadena de custodia.",
                  "2. Corrobora los hallazgos con telemetría del host. Aísla activos o bloquea indicadores tras validar el alcance.",
                  "3. Retira persistencia confirmada, restaura desde fuentes de confianza y rota credenciales expuestas."))
    observed_kinds = {fact.kind for _, fact in observed}
    actions = []
    if "unc_path" in observed_kinds:
        shares = list(dict.fromkeys(fact.value for _, fact in observed if fact.kind == "unc_path"))[:6]
        actions.append("Revisa sesiones y permisos SMB en " + _md(", ".join(shares)) + ". Limita el acceso a equipos autorizados.")
    if observed_kinds & {"http_filename", "smb_filename"}:
        label = f" ({_md(', '.join(incident_files[:6]))})" if incident_files else ""
        actions.append(f"Contrasta los nombres{label} con la auditoría de escritura. Deshabilita ejecución en carpetas de carga si no se requiere.")
    if incident_ports:
        actions.append("Valida destino y proceso de las conexiones de retorno candidatas a los puertos "
                       + ", ".join(incident_ports[:6]) + " antes de imponer bloqueos.")
    if "service_path" in observed_kinds:
        actions.append("Comprueba el origen, firma y configuración de arranque de los servicios citados antes de retirarlos.")
    if http_artifacts:
        actions.append("Cruza los identificadores de los flujos y las huellas recuperadas con la telemetría del host. "
                       "Verifica los procesos y las escrituras candidatas antes de intervenir.")
    lines.extend(f"{number}. {action}" for number, action in enumerate(actions, 4))
    lines.extend(("", "## 7. Limitaciones y siguientes pasos forenses", ""))
    for limitation in dict.fromkeys(
        note for item in case for note in item.limitations
        if item.observations or note not in memory_diagnostics(item)
    ):
        lines.append(f"- {limitation}")
    lines.extend(f"- {_md(note)}" for note in _packing_notes(case)
                 if not any(note in item.limitations for item in case))
    if not any(item.source == "memory" for item in case):
        lines.append("- Para validar procesos, sockets, servicios o base del kernel, aporta exportaciones JSON de Volatility 3.")
    if not any(item.source == "sample" for item in case):
        lines.append("- Para comparar con el archivo real en disco o evaluar una familia candidata, aporta la muestra del host y reglas YARA locales.")
    if http_artifacts:
        lines.append("- Las rutas literales del cuerpo HTTP describen indicios estáticos. Falta corroborar ejecución o escritura en el host.")
    lines.append("- Las atribuciones y la función de C2 requieren corroboración independiente. Inteligencia externa: sin consultas.")
    return "\n".join(lines).rstrip() + "\n"
