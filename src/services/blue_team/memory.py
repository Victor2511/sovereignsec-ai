"""Selección de datos de memoria y respuestas a partir de observaciones disponibles."""

import re

from src.tools.memory_forensics import DEFAULT_DUMP_PLUGINS, REVIEW_LABELS, memory_diagnostics

from .evidence import _all, _basename, _fold, _known_sources, _reference
from .intents import _C2_REQUEST, _FILE, _PERSISTENCE_PATH, _REPORT, _SHELL_PROCESS, _SUMMARY
from .models import CaseAnswer, CaseMode


_MEMORY_ROUTES = (
    (r"\b(?:cmdline|comandos?|argumentos)\b", {"command_line"}, "cmdline"),
    (r"\b(?:filescan|ejecutables?|archivos?|carpetas?|rutas?)\b", {"disk_path", "service_path"}, "filescan"),
    (r"\b(?:svcscan|servicios?)\b", {"service", "service_path"}, "svcscan"),
    (r"\b(?:netscan|puertos?|sockets?|conexiones?|trafico saliente)\b", {"socket_peer", "local_port", "remote_port"}, "netscan"),
    (r"\b(?:pstree|pslist|procesos?|pid)\b", {"process", "network_process"}, "pstree"),
)
_MEMORY_LITERAL = re.compile(
    r"""["“]([^"”]+)["”]|((?:[a-z]:[\\/]|\\\\)[^\s,;?]+|(?<!\w)\.[a-z0-9]{2,6}\b|"""
    r"""[\w-]+\.(?:exe|dll|sys|bat|cmd|ps1|aspx|bin)\b|\b(?:system32|inetpub)\b)"""
)


def _review_kind(query):
    if re.search(r"\bkdbg\b|kddebuggerdatablock", query):
        return "kdbg"
    if re.search(r"\b(profile|perfil)\b", query):
        return "memory_profile"
    if re.search(r"pool[ _-]?tag|etiqueta (?:del? )?pool", query):
        return "pool_address" if re.search(r"address|direccion|offset|fisic|physical", query) else "pool_tag"
    if re.search(r"flink|forward link|enlace (?:hacia |de )?(?:adelante|avance|siguiente)|activeprocesslinks", query):
        return "forward_process"
    if re.search(r"\bvads?\b|(?:pe|ejecutable)s? (?:inyect|inject)", query):
        return "private_pe"
    if re.search(r"(?:offset|desplazamiento|direccion|address).*(?:fisic|physical)|physical offset", query):
        return "physical_process"
    if re.search(r"hidden|ocult|desvinculad|unlinked|dkom", query):
        return "hidden_path" if re.search(r"path|ruta", query) else "hidden_process"
    if re.search(r"\b(?:which malware|what malware|que malware|familia|malware family)\b", query):
        return "memory_family"
    return None


def _asks_callback_port(query: str) -> bool:
    return bool(
        re.search(r"\b(?:puertos?|ports?)\b", query)
        and re.search(r"\b(?:escucha|retorno|reverse shell|shell inversa|listening|callback|calls? back)\b", query)
        and "memory" not in _known_sources(query)
        and not re.search(r"\b(?:pid|ppid|memory|dump|sockets?|proceso|process)\b", query)
    )


def memory_plugins_for_question(question: str, mode: CaseMode) -> tuple[str, ...]:
    query = _fold(question)
    report = mode == "report" or (mode == "auto" and _REPORT.search(query))
    if not report and _asks_callback_port(query):
        return ()
    if not report and _SHELL_PROCESS.match(query) and not re.search(r"\b(?:puerto|port|cmdline|pslist)\b", query):
        return ("netscan", "pstree")
    if not report and _PERSISTENCE_PATH.match(query) and not re.search(r"\b(?:filescan|cmdline|pslist)\b", query):
        return ("pstree", "svcscan")
    if not report and not re.search(r"\b(?:memory|memoria|volcado|dump|vmem|mem)\b", query):
        if _C2_REQUEST.search(query) and re.search(r"\b(?:fqdn|dominio|domain)\b", query):
            return ()
        if re.search(r"\b(?:family|familia)\b", query) and re.search(r"\b(?:hash|sandbox|payload|muestra|sample)\b", query):
            return ()
    if not report and (kind := _review_kind(query)):
        return ("info",) if kind in {"memory_profile", "kdbg"} else ("process_review",)
    if not report and _known_sources(query) == {"network"} and not re.search(r"\b(?:pid|process|proceso)\b", query):
        return ()
    routes = (
        (r"\b(?:kernel|nucleo|sistema operativo|windows version)\b", ("info",)),
        (r"\b(?:inyec\w+|malfind)\b", ("malfind",)),
        (r"\b(?:modules|modulos? (?:del kernel|del nucleo))\b", ("modules",)),
        (r"\b(?:dll\w*|modulos?(?! (?:del kernel|del nucleo)))\b", ("dlllist",)),
        (r"\b(?:cmdline|command line|argumentos|comandos?)\b", ("cmdline",)),
        (r"\b(?:svcscan|persistencia|servicios?|persistence|on.disk path)\b", ("svcscan", "pstree")),
        (r"\b(?:filescan|ejecutables?|carpetas?|archivos? .*\b(?:memoria|volcado|memdump)|disk path|rutas? .*disco)\b", ("filescan",)),
        (r"\b(?:puertos?|sockets?|conexiones?|netscan|trafico saliente|reverse shell|shell inversa)\b", ("netscan",)),
        (r"\b(?:pslist|lista de procesos|procesos activos)\b", ("pslist",)),
        (r"\b(?:pstree|pid|ppid|procesos?|process(?:es)?)\b", ("pstree",)),
    )
    relevant = tuple(plugin for pattern, plugins in routes if re.search(pattern, query) for plugin in plugins)
    if report or (_SUMMARY.search(query) and re.search(r"\b(?:memoria|memdump|volcado|mem)\b", query)):
        return tuple(dict.fromkeys((*DEFAULT_DUMP_PLUGINS, *relevant)))
    if not relevant and re.search(r"\b(?:info|memoria|memdump|volcado|mem)\b", query):
        return ("info",)
    return tuple(dict.fromkeys(relevant))


def _linked_process_answer(case, intent):
    """Preserve snapshot and row identity when joining a child, its parent and a socket."""
    path_request = _PERSISTENCE_PATH.match(intent)
    shell_request = _SHELL_PROCESS.match(intent)
    if not (path_request or shell_request) or re.search(r"\b(?:pid\s*[:=]?\s*\d+|puertos?|ports?)\b", intent):
        return None
    samples = {_basename(item.name) for item in case if item.source == "sample"}
    callbacks = {f.value: (item, f) for item, f in _all(case) if f.kind == "callback_peer"}
    candidates = []
    for item in case:
        if item.source != "memory":
            continue
        rows = {}
        for fact in item.observations:
            if fact.pid:
                rows.setdefault((fact.pid, fact.reference), {})[fact.kind] = fact
        owners = {}
        for (pid, _), row in rows.items():
            if "network_process" in row and "socket_peer" in row:
                owners.setdefault(pid, []).append((row["network_process"], row["socket_peer"]))
        for (pid, _), row in rows.items():
            path, parent = row.get("disk_path"), row.get("ppid")
            if not path or not parent or not re.match(r"(?i)^[a-z]:\\.+\.exe$", path.value):
                continue
            named = _basename(path.value) in samples
            startup = bool(re.search(r"\\startup\\", path.value, re.I))
            if path_request and not shell_request and (startup or named):
                detail = f"{path.value}\nObservado · {_reference(item, path)} · PPID {parent.value}"
                if startup:
                    detail += "\nRuta de inicio automático compatible con persistencia. No demuestra una escritura."
                candidates.append(((startup, named), detail, pid))
            elif shell_request:
                for owner, peer in owners.get(parent.value, ()):
                    callback = callbacks.get(peer.value)
                    if not (callback or startup or named):
                        continue
                    detail = (f"{owner.value} (PID {owner.pid}) · {peer.value}\n"
                              f"Socket observado · {_reference(item, peer)}\n"
                              f"Proceso hijo · {path.value} · PPID {parent.value} · {_reference(item, path)}")
                    if callback:
                        detail += f"\nMismo destino y puerto de retorno · {_reference(*callback)}"
                    candidates.append(((bool(callback), startup, named), detail, owner.pid))
    if not candidates:
        if shell_request and re.search(r"\b(?:spawn\w*|lanza\w*|inicia\w*|engendra\w*|proceso hijo)\b", intent):
            diagnostics = [note for item in case for note in memory_diagnostics(item)]
            return CaseAnswer("\n".join([
                "No se pudo vincular el proceso padre con una conexión y un hijo en el mismo volcado.",
                "Contrasta PID y PPID de windows.pstree con el propietario y destino de windows.netscan.",
                *diagnostics[:3],
            ]), "field")
        return None
    best = max(score for score, _, _ in candidates)
    hits = [(detail, pid) for score, detail, pid in candidates if score == best]
    lines = list(dict.fromkeys(detail for detail, _ in hits))[:5]
    if shell_request:
        lines.append("Inferido por correlación. La función de shell inversa queda sin confirmar.")
    pids = {pid for _, pid in hits}
    return CaseAnswer("\n\n".join(lines), "field", pids.pop() if len(pids) == 1 else None)


def _memory_field(case, query: str, focus_pid: str | None) -> CaseAnswer | None:
    """Ordena filas observadas y conserva juntas las columnas del mismo plugin."""
    intent = _FILE.sub(" ", query)
    if kind := _review_kind(intent):
        requested_pid = re.search(r"\bpid\s*[:=]?\s*(\d+)", intent)
        hits = [(item, fact) for item, fact in _all(case) if item.source == "memory"
                and fact.kind == kind and (not requested_pid or fact.pid == requested_pid[1])]
        if hits:
            if kind == "private_pe":
                hits.sort(key=lambda pair: int(pair[1].value.split()[0], 16), reverse=True)
            values = list(dict.fromkeys(fact.value for _, fact in hits))
            lines = [f"{REVIEW_LABELS[kind]} · {values[0]}"]
            for item, fact in hits[:12]:
                status = "Inferido" if fact.certainty == "inferred" else "Observado"
                detail = f"{fact.value} · " if len(values) > 1 else ""
                lines.append(f"- {detail}{status} · {_reference(item, fact)}")
            if kind == "private_pe":
                lines.append("Tamaño inclusivo del VAD. Las cabeceras PE en memoria privada ejecutable son indicios de inyección.")
            return CaseAnswer("\n".join(lines), "field", hits[0][1].pid or focus_pid)
        if all(item.source == "memory" for item in case) and any(item.disk_backed for item in case):
            notes = list(dict.fromkeys(note for item in case for note in memory_diagnostics(item)))
            return CaseAnswer("\n".join([REVIEW_LABELS[kind] + " · sin evidencia suficiente.", *notes[:3]]),
                              "field", focus_pid)
    shell = bool(re.search(r"\b(?:reverse shell|shell inversa)\b", intent))
    parent = bool(re.search(r"\b(?:ppid|padre)\b", intent))
    if re.search(r"\b(?:kernel|nucleo|malfind|inyeccion|dlllist|modules)\b", intent) or (parent and not shell):
        return None
    routes = [(kinds, plugin) for pattern, kinds, plugin in _MEMORY_ROUTES if re.search(pattern, intent)]
    if not routes and re.search(r"\b(?:donde|ubicacion|ruta)\b", intent) and _MEMORY_LITERAL.search(query):
        routes = [({"disk_path", "service_path"}, "filescan")]
    if not routes:
        return None
    kinds, plugin = routes[0]
    kinds = set(kinds)
    explicit_plugins = set(re.findall(r"\b(?:svcscan|filescan|pstree|pslist|cmdline|netscan)\b", intent))
    pid = re.search(r"\bpid\s*[:#=]?\s*(\d{1,10})\b", intent)
    endpoint = bool(re.search(r"\b(?:sockets?|conexiones?|netscan|trafico saliente)\b", intent))
    combined = (len(explicit_plugins) > 1 or (pid is not None and endpoint)
                or (shell and (endpoint or any(name == "pstree" for _, name in routes))))
    if combined:
        kinds.update(kind for group, _ in routes for kind in group)
    expand_context = combined and (pid is not None or shell)
    if expand_context:
        kinds.update({"process", "network_process", "command_line", "disk_path", "socket_peer", "remote_port", "local_port"})
    if parent:
        kinds.add("ppid")
    port = re.search(r"\bpuertos?\s*(?:tcp|udp)?\s*[:#=]?\s*(\d{1,5})\b", intent)
    if not port and (plugin == "netscan" or endpoint):
        port = re.search(r"(?<![\w.])\d{2,5}(?![\w.])", re.sub(r"\bpid\s*[:#=]?\s*\d+", "", intent))
    port_number = port[port.lastindex or 0] if port else None
    selected_pid = pid[1] if pid else focus_pid if re.search(r"\b(?:su|ese|dicho|mismo)\b", intent) else None
    query = query.replace("/", "\\")
    exclusion = re.search(r"\b(?:fuera de|excepto|excluye)\s+([^?;]+?)(?=\s+que\b|[?;]|$)", query)
    excluded = set()
    if exclusion:
        excluded.update(re.findall(r"\b(?:system32|inetpub)\b", exclusion[1]))
        excluded.update(a or b for a, b in _MEMORY_LITERAL.findall(exclusion[1]))
        query = query[:exclusion.start()] + " " + query[exclusion.end():]
    literals = {a or b for a, b in _MEMORY_LITERAL.findall(query)}
    if re.search(r"\bejecutables?\b", intent) and not literals:
        literals.add(".exe")
    words = set(re.findall(r"\b[a-z0-9_-]{4,}\b", intent)) - {
        "windows", "memoria", "volcado", "fuera", "lista", "listar", "muestra", "cuales", "observaste",
        "procesos", "servicios", "comando", "comandos", "conexiones", "archivo", "archivos", "ruta", "rutas",
        "ejecutables", "puerto", "puertos", "disco", "encontraste", "system32", "inetpub", "sobre",
    }
    ranked = []
    direction = ("remote_port" if re.search(r"\b(?:remoto|destino|saliente)\b", intent)
                 else "local_port" if re.search(r"\bpuertos? locales?\b", intent) else None)
    if not combined and plugin == "netscan" and direction and not endpoint:
        kinds = {direction}
    socket_rows = False
    for item in case:
        rows = {}
        if item.source != "memory":
            continue
        for fact in item.observations:
            rows.setdefault(fact.reference, []).append(fact)
        network_pids = {fact.pid for fact in item.observations if fact.kind == "socket_peer" and fact.pid}
        for reference, facts in rows.items():
            row_plugin = reference.partition(",")[0].removeprefix("windows.")
            if explicit_plugins and not expand_context and row_plugin not in explicit_plugins:
                continue
            targets = [fact for fact in facts if fact.kind in kinds and
                       (selected_pid is None or fact.pid == selected_pid)]
            if not targets:
                continue
            text = " ".join(_fold(fact.value).replace("/", "\\") for fact in facts if fact.kind != "pid")
            if any(term in text for term in excluded):
                continue
            hits = sum(bool(re.search(
                ("" if term.startswith(".") else r"(?<![\w.-])") + re.escape(term) + r"(?![\w.])", text,
            )) for term in literals)
            if literals and not hits:
                continue
            ports = {fact.value for fact in facts if fact.kind in ({direction} if direction else {"local_port", "remote_port"})}
            if port_number and (not combined or row_plugin == "netscan") and port_number not in ports and not (direction != "local_port" and any(
                fact.kind == "socket_peer" and fact.value.endswith(f"]:{port_number}") for fact in facts
            )):
                continue
            if row_plugin == "netscan" and any(fact.kind == "socket_peer" or (
                fact.kind in {"remote_port", "local_port"} and fact.value.isdecimal() and int(fact.value) > 0
            ) for fact in facts):
                socket_rows = True
            score = (hits, len(words & set(re.findall(r"\b[a-z0-9_-]{4,}\b", text))),
                     targets[0].pid in network_pids, any(fact.kind == "socket_peer" for fact in facts),
                     not bool(re.search(r"\\(?:system32|syswow64)\\", text)))
            ranked.append((score, item, targets, facts, row_plugin))
    notes = []
    if (endpoint or combined and shell) and not socket_rows:
        scope = f" para el PID {selected_pid}" if selected_pid else ""
        notes.append(f"windows.netscan no aportó sockets observables{scope} en la evidencia consultada. "
                     "Esto no permite determinar si hubo conexiones cerradas o ausentes de la captura.")
        notes.extend(dict.fromkeys(note for item in case for note in memory_diagnostics(item)
                                   if not note.startswith("windows.") or note.startswith("windows.netscan.")))
    if combined and selected_pid and "cmdline" in explicit_plugins and not any(row[4] == "cmdline" for row in ranked):
        notes.append(f"windows.cmdline no aportó una línea de comando observable para el PID {selected_pid}.")
    if not ranked:
        notes = list(dict.fromkeys([*notes, *(note for item in case for note in memory_diagnostics(item))]))
        return CaseAnswer("\n".join(["No se encontraron coincidencias en la evidencia de memoria consultada.",
                                     f"Consulta o importa la exportación de windows.{plugin}.", *notes]), "field", selected_pid)
    ranked.sort(key=lambda row: row[0], reverse=True)
    if combined:
        first_by_plugin = {}
        for index, row in enumerate(ranked):
            first_by_plugin.setdefault(row[4], index)
        first = set(first_by_plugin.values())
        ranked = [row for _, row in sorted(enumerate(ranked), key=lambda entry: entry[0] not in first)]
    lines = []
    for _, item, targets, facts, row_plugin in ranked[:8]:
        displayed = targets
        if row_plugin == "netscan":
            preferred = [fact for fact in targets if fact.kind == "socket_peer" and endpoint
                         or fact.kind in {"local_port", "remote_port"} and fact.value == port_number]
            displayed = preferred or targets
        values = list(dict.fromkeys(f"PPID {fact.value}" if fact.kind == "ppid" else fact.value for fact in displayed))
        if row_plugin == "netscan" and (endpoint or port_number) and (
            owner := next((fact.value for fact in facts if fact.kind == "network_process"), None)
        ):
            values.append(owner)
        fact = targets[0]
        identity = f" (PID {fact.pid})" if fact.pid and (plugin == "pstree" or endpoint or port_number or combined) else ""
        certainty = "Confirmado por evidencia" if fact.certainty == "observed" else "Inferido por correlación"
        lines.append(f"{' · '.join(values)}{identity}\n{certainty} · {_reference(item, fact)}")
    if len(ranked) > 8:
        lines.append(f"{len(ranked) - 8} coincidencias adicionales. Acota por ruta, nombre, puerto o PID.")
    pids = {row[2][0].pid for row in ranked if row[2][0].pid}
    lines.extend(notes)
    if shell:
        lines.append("Las filas de memoria describen procesos y conexiones observados. La atribución a una shell inversa queda sin confirmar.")
    return CaseAnswer("\n\n".join(lines), "field", pids.pop() if len(pids) == 1 else selected_pid)
