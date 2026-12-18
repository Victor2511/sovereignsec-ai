"""Resolución determinista de preguntas y selección del modo de respuesta."""

import re
from collections.abc import Callable

from src.tools.dfir_evidence import CaseEvidence
from src.tools.endpoint_image import INTENTS as ENDPOINT_INTENTS, LABELS as ENDPOINT_LABELS
from src.tools.memory_forensics import memory_diagnostics

from .evidence import (
    _KINDS,
    _PRIVATE,
    _all,
    _baseline,
    _basename,
    _fold,
    _key_evidence,
    _known_sources,
    _overlaps,
    _packing_notes,
    _reference,
)
from .intents import _C2_REQUEST, _FILE, _REPORT, _SUMMARY, _VERDICT_REQUEST
from .memory import (
    _asks_callback_port,
    _linked_process_answer,
    _memory_field,
    _review_kind,
    memory_plugins_for_question,
)
from .models import CaseAnswer, CaseMode
from .network import (
    _named_artifact,
    _network_artifact_answer,
    _network_comparison,
    _network_evidence_answer,
    _smb_inventory,
    _transfer_status,
)
from .samples import (
    _elf_field,
    _malware_field,
    _sample_imports,
    _sample_strings,
    _sample_structure,
    _sample_yara,
)


_RULES = (
    (r"\b(?:reverse shell|shell inversa|shell)\b", "reverse_port", "Falta vincular un socket con el proceso y una shell."),
    (r"\b(?:c2|c&c|comando y control|command.and.control)\b", "c2", "Falta vincular el dominio con una sesión y un proceso o muestra."),
    (r"\b(?:modules|modulos? (?:del kernel|del nucleo))\b", "module_path", "Importa windows.modules."),
    (r"\b(?:kernel|nucleo)\b", "kernel_base", "Importa windows.info con Kernel Base."),
    (r"\b(?:unc|tree connect|recurso compartido)\b", "unc_path", "Falta una solicitud SMB2 Tree Connect legible."),
    (r"\b(?:user.agent|cabeceras?|headers?|herramienta http|which tool)\b", "http_headers", "Falta una cabecera HTTP legible."),
    (r"\b(?:webshell|subio|subid[oa]|upload(?:ed)?|transferid[oa]|transfirio|archivo.*smb)\b", "file_name",
     "Falta el nombre en HTTP multipart o en una solicitud SMB2 CREATE, o evidencia de transferencia."),
    (r"\b(?:reconocimiento|reconnaissance|recon|escaneo|barrido)\b", "scan_source", "Faltan intentos a múltiples puertos en la captura."),
    (r"\b(?:packer|empaquetador|ofuscacion|upx|mpress)\b", "packer", "Falta un PE con indicios de empaquetado."),
    (r"\b(?:familia|family|atribucion)\b", "malware_family", "Las huellas cotejadas y las reglas evaluadas no aportaron una familia verificable."),
    (r"\b(?:filescan|archivos? .*\b(?:memoria|volcado|memdump))\b", "disk_path",
     "Importa windows.filescan para consultar nombres de archivo recuperables."),
    (r"\b(?:persistencia|persistence|on.disk path|ruta.*disco|binary path|servicios?|service path)\b", "disk_path",
     "Importa windows.svcscan o windows.pstree con la ruta y corrobora el mecanismo de arranque."),
    (r"\b(?:comandos?|cmdline|command.line|argumentos)\b", "command_line", "Importa windows.cmdline para el PID."),
    (r"\b(?:sha256|sha-256)\b", "sha256", "Importa el archivo cuya huella quieres calcular."),
    (r"\b(?:sha1|sha-1)\b", "sha1", "Importa la muestra para calcular SHA-1."),
    (r"\bmd5\b", "md5", "Importa la muestra para calcular MD5."),
    (r"\b(?:yara|firma)\b", "yara_match", "Importa la muestra junto con reglas YARA locales."),
    (r"\bmutex\b", "mutex", "Importa la muestra y comprueba sus cadenas."),
    (r"\b(?:inyeccion|malfind|region)\b", "memory_region", "Importa windows.malfind para el PID."),
    (r"\b(?:dlls?|dlllist|modulos?|modules)\b", "module_path", "Importa windows.dlllist o windows.modules."),
    (r"\b(?:ppid|proceso padre|padre|spawning)\b", "ppid", "Importa windows.pslist o windows.pstree."),
    (r"\b(?:puertos?|ports?|sockets?|conexiones?|netscan)\b", "ports", "Falta un encabezado de transporte o una exportación de windows.netscan."),
    (r"\b(?:procesos?|process(?:es)?|pid|pslist|pstree)\b", "processes", "Importa windows.pslist, windows.pstree o windows.netscan."),
    (r"\b(?:fqdn|dominios?|dns|sni)\b", "domains", "Falta DNS, SNI, Host de HTTP o una cadena de la muestra."),
    (r"\b(?:ip|direccion)\b", "ips", "Falta la captura de red o una exportación de windows.netscan."),
    (r"\b(?:uri|url|ruta http)\b", "http_path", "Falta una solicitud HTTP legible."),
)


_VERDICT = re.compile(r"\b(?:malware|malicios[oa]|sospechos[oa]|malicious|suspicious)\b")


_API_REQUEST = re.compile(r"\b(?:apis?|importaciones|imports|capacidades|capabilities)\b")
_PE_FIELDS = re.compile(r"\b(?:seccion(?:es)?|entropia(?:s)?|entry[ -]point|punto de entrada|rva)\b")
_COMPARE = re.compile(r"\b(?:compar\w*|contrasta\w*|diferen\w*|cambia\w*|cambios?|versus|vs|frente a|antes y despues)\b")
_UNPACKED = re.compile(r"\b(?:desempa[qc]\w*|descompri\w*|copia derivada|unpack\w*)\b")


_INVENTORY = re.compile(
    r"\b(?:inventario (?:de )?(?:herramientas|entornos)|entornos? disponibles|herramientas? (?:disponibles|instaladas)|"
    r"(?:herramientas?|entornos?).{0,75}\b(?:disponib\w*|instalad\w*|detectad\w*|hay|tienes)\b|"
    r"(?:que|cual(?:es)?) (?:hay|tienes).{0,40}\b(?:herramientas?|entornos?)|"
    r"dfir_wsl_auto_install|aprovisionamiento)\b"
)


def _overview(case, *, verdict: bool = False) -> str:
    facts = _key_evidence(case)
    if verdict:
        if any(fact.kind in {"yara_match", "malware_family"} for _, fact in facts):
            lead = "Coincidencia con reglas YARA locales. Su significado depende de la regla y requiere corroboración."
        elif any(fact.kind == "packer" for _, fact in facts):
            lead = "Muestra empaquetada, con indicios para revisión. La evidencia estática disponible no confirma que sea malware."
        else:
            lead = "Veredicto indeterminado con la evidencia estática disponible."
    else:
        lead = "Hallazgos de " + ", ".join(item.name for item in case)
    lines = [lead]
    for item, fact in facts[:8]:
        label = {"callback_port": "Puerto de retorno candidato", "reverse_port": "Puerto asociado a un indicio de shell",
                 "http_tool": "Herramienta declarada en HTTP", "packer": "Empaquetador probable",
                 "smb_filename": "Nombre solicitado en SMB2", "file_type": "Formato"}.get(fact.kind, fact.kind)
        certainty = "Inferido por correlación" if fact.certainty == "inferred" else "Confirmado por evidencia"
        lines.append(f"- {label}: {fact.value} · {certainty} · {_reference(item, fact)}")
    if not facts:
        lines.append(f"Observaciones conservadas: {sum(len(item.observations) for item in case)}.")
        lines.extend(f"- {finding['title']} · {item.name}" for item in case for finding in item.findings)
    for item in case:
        if not item.observations:
            lines.extend(f"- {item.name} · {note}" for note in memory_diagnostics(item))
    if verdict:
        lines.extend(f"SHA-256 de {item.name}: {item.sha256}" for item in case)
        details = [(item, fact) for item, fact in _all(case)
                   if fact.kind in {"pe_section", "pe_entry_section", "pe_entry_point", "packer_marker",
                                    "sample_capability", "sample_url", "tool_string"}]
        for item, fact in details[:10]:
            lines.append(f"- {fact.value} · {_reference(item, fact)}")
        lines.append("Prioridad de triaje: conservar la muestra y contrastar la huella con inteligencia de confianza, "
                     "reglas locales o telemetría de ejecución obtenida en aislamiento.")
        lines.extend(_packing_notes(case))
    return "\n".join(lines)


def _next_attribution(case) -> str:
    packed = any(fact.kind == "packer" for _, fact in _all(case))
    derived = any(fact.kind == "unpacked_sha256" for _, fact in _all(case))
    first = ("Descomprime una copia en un entorno aislado y revisa sus cadenas internas. "
             if packed and not derived else "Revisa las cadenas filtradas de la muestra o de su copia derivada. ")
    return (first + "Cruza los dominios candidatos con DNS/SNI del PCAP y con el proceso propietario de la conexión "
            "en windows.netscan. Para familia, contrasta la huella y las coincidencias YARA con evidencia independiente.")


def resolve_question(
    case: tuple[CaseEvidence, ...], question: str, *,
    mode: CaseMode, focus_pid: str | None,
    render_case_report: Callable[[tuple[CaseEvidence, ...]], str],
    tool_inventory: Callable[[], dict[str, str]],
) -> CaseAnswer:
    full_case = case
    query = _fold(question)
    filenames = [match[1] for match in _FILE.finditer(question)]
    file_keys = {name.casefold() for name in filenames}
    copy_keys = {fact.value.casefold() for _, fact in _all(case) if fact.kind == "unpacked_name"}
    named = tuple(item for item in case if item.name.casefold() in file_keys or
                  any(fact.kind == "unpacked_name" and fact.value.casefold() in file_keys for fact in item.observations))
    loaded = {item.name.casefold() for item in named} | (copy_keys & file_keys)
    missing_source = next((name for name in filenames
                           if name.lower().endswith((".pcap", ".pcapng", ".json", ".mem", ".vmem"))
                           and name.casefold() not in loaded), None)
    if missing_source:
        return CaseAnswer("El archivo nombrado no está incorporado al caso.", "field", focus_pid)
    if named:
        case = named
    elif filenames:
        by_type = _known_sources(query)
        if by_type:
            case = tuple(item for item in case if item.source in by_type)
    verdict = bool(_VERDICT.search(query))
    artifacts = [name for name in filenames if not name.lower().endswith((".pcap", ".pcapng", ".json", ".mem", ".vmem"))
                 and name.casefold() not in loaded]
    if mode == "report" or (mode == "auto" and _REPORT.search(query)):
        if filenames and not named and not artifacts:
            return CaseAnswer("El archivo nombrado no está incorporado al caso.", "field", focus_pid)
        return CaseAnswer(render_case_report(case), "report", focus_pid)
    if elf_answer := _elf_field(case, query, focus_pid):
        return elf_answer
    images = [item for item in case if item.disk_backed and item.name.lower().endswith(".ad1")]
    for kind, pattern in ENDPOINT_INTENTS:
        if images and re.search(pattern, query):
            results = [f"{fact.value} · {_reference(item, fact)}" for item in images
                       for fact in item.observations if fact.kind == kind]
            if results or len(images) == len(case):
                detail = "\n".join(results) or "Sin coincidencias verificables en los miembros inspeccionados."
                return CaseAnswer(ENDPOINT_LABELS[kind] + "\n" + detail, "field", focus_pid)
    intent = _FILE.sub(" ", query)
    artifact_keys = [_basename(name[:-4] + ".aspx" if name.lower().endswith(".apx") else name)
                     for name in artifacts]
    if _asks_callback_port(query):
        captures = tuple(item for item in case if item.source == "network")
        if not captures:
            return CaseAnswer(
                "No hay una captura de red activa en esta consulta. Incorpora el archivo .pcap o .pcapng "
                "en Evidencias del caso → Red. El historial por sí solo no contiene los paquetes.",
                "field", focus_pid,
            )
        rows = [(item, fact) for item, fact in _all(captures) if fact.kind in {"callback_port", "reverse_port"}
                and (not artifact_keys or any(f"solicitó {name};" in fact.reference.casefold() for name in artifact_keys))]
        if rows:
            return CaseAnswer("\n\n".join(
                f"{fact.value}\nInferido por correlación del SYN y el tráfico posterior · {_reference(item, fact)}"
                for item, fact in rows[:6]
            ), "field", focus_pid)
        names = ", ".join(item.name for item in captures)
        return CaseAnswer(f"No observable en {names}. No se correlacionó un puerto de retorno con lo solicitado.",
                          "field", focus_pid)
    if any(item.source == "memory" for item in case):
        if linked := _linked_process_answer(case, intent):
            return linked
    if network_answer := _network_evidence_answer(case, intent, focus_pid):
        return network_answer
    known_sources = _known_sources(query)
    memory_selected = "memory" in known_sources or any(item.source == "memory" for item in named)
    shell_context = re.search(r"\b(?:reverse shell|shell inversa)\b", intent)
    implicit_memory = not known_sources and not named and (
        all(item.source == "memory" for item in case) or shell_context and any(item.source == "memory" for item in case)
    )
    if memory_selected or (case and implicit_memory) or (
        _review_kind(intent) and any(item.source == "memory" for item in case)
        and (all(item.source == "memory" for item in case) or "memory" in intent)
    ):
        if memory_answer := _memory_field(case, query, focus_pid):
            return memory_answer
    if "network" not in known_sources and (not artifacts or any(
        fact.kind == "sample_member" and _basename(fact.value) in {_basename(name) for name in artifacts}
        for _, fact in _all(case)
    ) or not any(item.source == "network" for item in case)):
        if malware_answer := _malware_field(case, intent, focus_pid):
            return malware_answer
    if re.search(r"\b(?:ruido|linea base|trafico (?:normal|rutinario)|baseline)\b", intent):
        return CaseAnswer(_network_comparison(case), "field", focus_pid)
    if re.search(r"\b(?:unc|tree connect)\b", intent) and re.search(r"\b(?:smb2|archivos?|antes)\b", intent):
        return CaseAnswer(_smb_inventory(case, artifact_keys, "antes" in intent), "field", focus_pid)
    if forensic_answer := _network_artifact_answer(case, intent, filenames, focus_pid):
        return forensic_answer
    if artifact_keys and re.search(r"\b(?:transferen\w*|ejecuci\w*|ejecuto|escritur\w*|escribio)\b", intent):
        return CaseAnswer(_transfer_status(case, artifact_keys), "field", focus_pid)
    samples = tuple(item for item in case if item.source == "sample")
    wants_c2 = bool(_C2_REQUEST.search(intent))
    wants_family = bool(re.search(r"\b(?:familia|family|atribucion)\b", intent))
    wants_verdict = bool(_VERDICT_REQUEST.search(intent))
    wants_strings = bool(re.search(r"\b(?:strings|cadenas|registro|mutex(?:es)?)\b", intent))
    wants_runtime = bool(re.search(r"\b(?:marcas? de (?:runtime|empaquetado)|indicadores? de runtime)\b", intent))
    wants_inventory = bool(_INVENTORY.search(intent))
    wants_yara = bool(re.search(r"\byara\b", intent))
    pe_fields = bool(_PE_FIELDS.search(intent))
    asks_about_named_binary = any(name.lower().endswith((".exe", ".dll", ".bin")) for name in filenames)
    pe_context = bool(samples or re.search(r"\b(?:pe|binario|muestra|upx|empaquetador)\b", intent)
                      or asks_about_named_binary)
    unpacked_mentioned = bool(_UNPACKED.search(intent) or file_keys & copy_keys)
    both_files = unpacked_mentioned and ("original" in intent or bool(file_keys - copy_keys and file_keys & copy_keys))
    general_change = bool(re.search(r"\bque cambia(?:ron)? (?:al|tras|despues de)\b", intent))
    compare = bool(pe_context and ((pe_fields and (_COMPARE.search(intent) or both_files))
                                   or (unpacked_mentioned and _COMPARE.search(intent) and (not wants_strings or general_change))))
    structure = bool(compare or (pe_context and pe_fields and not _API_REQUEST.search(intent)
                                 and not re.search(r"\b(?:packer|empaquetador|ofuscar)\b", intent)))
    details_query = structure or wants_yara or wants_inventory
    if (details_query or (wants_c2 and (wants_family or samples))
            or (wants_verdict and (wants_c2 or wants_family))):
        lines = []
        if asks_about_named_binary and not named:
            samples = ()
        if structure:
            if samples:
                copy_only = bool(not compare and ((file_keys and file_keys <= copy_keys)
                                                   or (_UNPACKED.search(intent) and "original" not in intent)))
                lines.append(_sample_structure(samples, compare=compare, copy_only=copy_only))
            else:
                lines.append("Incorpora la muestra solicitada para consultar las secciones y el punto de entrada.")
        if wants_inventory:
            lines.append("Herramientas y entornos detectados\n" + "\n".join(
                f"- {tool} · {status}" for tool, status in tool_inventory().items()
            ))
        verdict_text = _overview(samples, verdict=True) if wants_verdict and samples else ""
        conclusion, _, details = verdict_text.partition("\n")
        if conclusion:
            lines.append(conclusion)
        if wants_verdict and not samples:
            lines.append("Veredicto indeterminado. El caso no contiene la muestra solicitada.")
        matches = []
        if wants_c2:
            sources_for_c2 = tuple(item for item in full_case if item.source != "sample" or item in samples)
            matches = [(value, sources) for group, value, sources in _overlaps(sources_for_c2)
                       if group == "dominio" and {"network", "sample"} <= sources.keys() and not _baseline(value)]
        intel = [(item, f) for item, f in _all(samples) if f.kind == "sample_c2_intel"] if wants_c2 else []
        for item, indicator in intel[:6]:
            lines.append(f"FQDN de C2: {indicator.value} · Inferido por inteligencia externa · {_reference(item, indicator)}")
            for origin, fact in _all(full_case):
                if fact.kind == "memory_domain_literal" and fact.value == indicator.value:
                    lines.append(f"Cadena observada en memoria · {_reference(origin, fact)}")
            lines.append("La atribución externa y las cadenas por sí solas no demuestran una conexión del equipo.")
        if wants_c2 and matches:
            for value, sources in matches[:3]:
                refs = " | ".join(_reference(item, fact) for item, fact in sources.values())
                lines.append(f"FQDN de C2: {value} es un candidato correlacionado. Su función de C2 no está verificada. · {refs}")
        elif wants_c2 and not intel:
            lines.append("FQDN de C2: no observable en la evidencia actual. Falta vincular un dominio con una sesión y la muestra o proceso.")
        families = [(item, fact) for item, fact in _all(case) if fact.kind == "malware_family"]
        if wants_family and families:
            lines.extend(f"Familia candidata: {fact.value} · {_reference(item, fact)}"
                         for item, fact in families[:4])
        elif wants_family:
            lines.append("Familia: sin atribución verificable. Falta una coincidencia YARA con metadato family o evidencia independiente.")
        if wants_yara:
            lines.append(_sample_yara(samples))
        if details_query and not structure and (wants_strings or wants_runtime) and samples:
            lines.append(_sample_strings(samples, runtime_only=not wants_strings))
        if (wants_c2 and not matches and not intel) or (wants_family and not families):
            lines.append(_next_attribution(case))
        if details:
            lines.append("Evidencia estática\n" + details)
        return CaseAnswer("\n\n".join(lines), "field", focus_pid)
    if samples and _API_REQUEST.search(intent):
        answer = _sample_imports(samples)
        if wants_strings:
            answer += "\n\n" + _sample_strings(samples)
        return CaseAnswer(answer, "field", focus_pid)
    if samples and not wants_strings and re.search(r"\b(?:ghidra|ida|xrefs?|referencias cruzadas)\b", intent):
        rows = [(item, fact) for item, fact in _all(samples)
                if fact.kind in {"reverse_export", "re_import", "re_function", "re_xref"}]
        return CaseAnswer("\n".join(f"- {fact.value} · {_reference(item, fact)}" for item, fact in rows[:18])
                          or "Incorpora una exportación JSON de Ghidra o IDA vinculada por SHA-256 a la muestra.",
                          "field", focus_pid)
    if (wants_strings or wants_runtime) and samples:
        return CaseAnswer(_sample_strings(samples, runtime_only=not wants_strings), "field", focus_pid)
    if re.search(r"\b(?:packer|empaquetador|empaquetar|ofuscar)\b", intent) and re.search(r"seccion|entropia|evidencia", intent):
        samples = tuple(item for item in case if item.source == "sample")
        packers = [(item, fact) for item, fact in _all(samples) if fact.kind == "packer"]
        if packers:
            details = [(item, fact) for item, fact in _all(samples)
                       if fact.kind in {"pe_section", "packer_marker", "pe_entry_section", "sample_capability"}]
            lines = [f"{packers[0][1].value} es el empaquetador probable."]
            lines.extend(f"- {fact.value} · {_reference(item, fact)}" for item, fact in details[:12])
            lines.extend(_packing_notes(samples))
            lines.append("El empaquetado y las importaciones estáticas no demuestran un comportamiento malicioso.")
            return CaseAnswer("\n".join(lines), "field", focus_pid)
    if stream := re.search(r"\b(tcp|udp)\s*\.\s*stream\s*(?:==|=|:)?\s*([0-9]{1,8})\b", query):
        stream_filter = f"{stream[1]}.stream == {int(stream[2])}"
        matches = [(item, fact) for item, fact in _all(case)
                   if fact.kind == "native_stream" and fact.value == stream_filter]
        if not matches:
            return CaseAnswer("Ese identificador de flujo no figura en el inventario TShark. "
                              "Comprueba el número de flujo y la disponibilidad de TShark.", "field", focus_pid)
        lines = [f"{stream_filter} · {_reference(item, fact)}" for item, fact in matches[:6]]
        lines.append(f'Consulta offline: tshark -n -r "<captura.pcapng>" -Y "{stream_filter}" -T fields -e frame.number')
        return CaseAnswer("\n".join(lines), "field", focus_pid)
    if verdict and (named or not artifacts) and not re.search(
        r"\b(?:familia|family|atribucion|packer|hash|sha256|c2|uploaded|subio|transfirio|filename)\b", query,
    ):
        samples = tuple(item for item in case if item.source == "sample")
        if samples:
            return CaseAnswer(_overview(samples, verdict=True), "field", focus_pid)
        if named or not artifacts:
            return CaseAnswer("No hay una muestra incorporada a la que pueda atribuir ese veredicto.", "field", focus_pid)
    if artifacts:
        contents = bool(re.search(r"\b(?:contenido|content|bytes|payload|cuerpo|datos)\b", query))
        return CaseAnswer(_named_artifact(case, artifacts, contents=contents), "field", focus_pid)
    if filenames and not named:
        return CaseAnswer("El archivo nombrado no está incorporado al caso.", "field", focus_pid)
    if _SUMMARY.search(query):
        sources = _known_sources(query)
        selected = tuple(item for item in case if not sources or item.source in sources)
        summary = _overview(selected) if selected else "No hay archivos de esa fuente incorporados al caso."
        return CaseAnswer(summary, "field", focus_pid)
    query = _FILE.sub(" ", query)
    kind, missing = next(
        ((kind, missing) for pattern, kind, missing in _RULES if re.search(pattern, query)),
        ("", "Indica el artefacto concreto, por ejemplo PID, ruta UNC, base del kernel o SHA-256."),
    )
    if kind == "reverse_port" and not re.search(r"\b(?:puertos?|ports?)\b", query):
        if re.search(r"\b(?:procesos?|process(?:es)?|pid)\b", query):
            pairs = [(value, sources) for group, value, sources in _overlaps(case) if group == "socket"]
            matches = []
            for value, sources in pairs:
                memory, peer = sources["memory"]
                process = next((fact for fact in memory.observations
                                if fact.kind == "network_process" and fact.pid == peer.pid
                                and fact.reference == peer.reference), None)
                if process:
                    refs = " | ".join(_reference(item, fact) for item, fact in sources.values())
                    matches.append(f"{process.value} (PID {process.pid}) · Inferido por correlación del endpoint {value} · {refs}")
            if matches:
                return CaseAnswer("\n".join(matches[:6]), "field", focus_pid)
            return CaseAnswer(
                "No observable en la evidencia actual.\nPara atribuir esta shell a un proceso se necesita vincular "
                "su conexión con un PID mediante windows.netscan y corroborar el árbol con windows.pstree.", "field", focus_pid,
            )
        banners = [(item, fact) for item, fact in _all(case) if fact.kind == "shell_banner"]
        if banners:
            return CaseAnswer("\n\n".join(
                f"{fact.value}\nInferido por correlación · {_reference(item, fact)}" for item, fact in banners[:8]
            ), "field", focus_pid)
    if kind == "reverse_port":
        candidates = [(item, fact) for item, fact in _all(case)
                      if fact.kind == "callback_port" and item.source == "network"]
        if candidates and not any(fact.kind == "reverse_port" for _, fact in _all(case)):
            return CaseAnswer("\n\n".join(
                f"{fact.value}\nInferido por correlación · Conexión de retorno posterior a una solicitud del "
                f"archivo. La función de shell no está confirmada.\n{_reference(item, fact)}"
                for item, fact in candidates[:8]
            ), "field", focus_pid)
    if kind == "c2":
        candidates = []
        for group, value, sources in _overlaps(case):
            if group == "dominio" and {"network", "sample"} <= sources.keys():
                refs = " | ".join(_reference(item, fact) for item, fact in sources.values())
                candidates.append(f"{value}\nInferido por correlación · Función de C2 sin verificar.\n{refs}")
        if candidates:
            return CaseAnswer("\n\n".join(candidates[:6]), "field")

    specified_pid = re.search(r"\bpid\s*[:#=]?\s*([0-9]{1,10})\b", query)
    selected_pid = specified_pid[1] if specified_pid else (
        focus_pid if re.search(r"\b(?:su|ese|dicho|mismo)\b", query) else None
    )
    requested_sources = _known_sources(query) or {item.source for item in named}
    kinds = _KINDS.get(kind, {kind})
    if kind == "http_headers" and re.search(r"\b(?:tool|herramienta|nmap)\b", query):
        recognized = {"http_tool"}
        if any(fact.kind in recognized for _, fact in _all(case)):
            kinds = recognized
    if kind == "processes" and re.search(r"\b(?:procesos?|process(?:es)?)\b", query):
        kinds = {"process", "network_process"}
    if kind == "ips" and "origen" in query:
        kinds = {"source_ip"}
    elif kind == "ips" and "destino" in query:
        kinds = {"destination_ip", "remote_ip"}
    if kind == "ports" and (selected_pid is not None or "memory" in requested_sources):
        kinds = {"remote_port", "local_port"}
        if re.search(r"\b(?:sockets?|conexiones?|netscan)\b", query):
            kinds = {"socket_peer"}
        if re.search(r"\b(?:remoto|destino|saliente)\b", query):
            kinds = {"remote_port"}
        elif re.search(r"\blocal\b", query):
            kinds = {"local_port"}
    matches = [
        (item, fact) for item, fact in _all(case)
        if fact.kind in kinds and (not requested_sources or item.source in requested_sources)
        and (selected_pid is None or fact.pid == selected_pid)
    ]
    if kind == "domains" and re.search(r"\bsni\b", query):
        matches = [(item, fact) for item, fact in matches if fact.kind == "tls_sni"]
    if kind == "file_name" and re.search(r"\b(?:malicioso|malicious|webshell|payload)\b", query):
        scripts = [(item, fact) for item, fact in matches
                   if fact.value.lower().endswith((".aspx", ".ashx", ".php", ".jsp"))]
        if scripts:
            matches = scripts
    if not matches:
        if kind in {"c2", "malware_family"}:
            missing += "\n" + _next_attribution(case)
        if kind == "packer":
            notes = _packing_notes(case)
            if notes:
                missing += "\n" + "\n".join(notes)
        plugins = memory_plugins_for_question(question, "field")
        if plugins or "memory" in requested_sources:
            failures = [note for item in case for note in memory_diagnostics(item)
                        if not item.observations or not note.startswith("windows.")
                        or any(note.startswith(f"windows.{plugin}.") for plugin in plugins)]
            if failures:
                missing += "\n" + "\n".join(failures)
        if kind == "reverse_port":
            scans = [(item, fact) for item, fact in _all(case) if fact.kind == "scan_source"]
            if scans:
                item, fact = scans[0]
                missing += f"\nLa captura sí registra un indicio de barrido ({_reference(item, fact)})."
        return CaseAnswer(f"No observable en la evidencia actual.\n{missing}", "field", selected_pid)
    if all(_PRIVATE.fullmatch(fact.value) for _, fact in matches):
        return CaseAnswer("No observable en la evidencia actual.\nAegisDoc ocultó los valores coincidentes.",
                          "field", selected_pid)
    lines = []
    for item, fact in matches[:8]:
        certainty = "Confirmado por evidencia" if fact.certainty == "observed" else "Inferido por correlación"
        if kind == "file_name":
            certainty += " · Nombre observado; transferencia o ejecución sin verificar"
        elif kind == "http_headers":
            certainty += " · Valor declarado en la cabecera"
        elif kind == "reverse_port":
            certainty += " · Puerto de destino del SYN en un flujo con indicio de shell"
        elif kind == "disk_path" and "persistencia" in query:
            certainty += " · Ruta observada; persistencia sin verificar"
        if _PRIVATE.search(fact.value):
            certainty += " · Valor parcialmente redactado"
        identity = f" (PID {fact.pid})" if fact.kind in {"process", "network_process"} and fact.pid else ""
        lines.append(f"{fact.value}{identity}\n{certainty} · {_reference(item, fact)}")
    if len(matches) > 8:
        lines.append(f"{len(matches) - 8} observaciones adicionales. Acota por fuente, artefacto o PID.")
    pids = {fact.pid for _, fact in matches if fact.pid is not None}
    if kind == "packer":
        lines.extend(_packing_notes(case))
    return CaseAnswer("\n\n".join(lines), "field", pids.pop() if len(pids) == 1 else selected_pid)
