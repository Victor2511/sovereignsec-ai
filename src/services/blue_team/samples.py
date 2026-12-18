"""Consultas sobre observaciones ya procesadas de muestras y archivos ELF."""

import re

from src.tools.elf_forensics import LABELS as ELF_LABELS

from .evidence import _all, _packing_notes, _reference
from .models import CaseAnswer


def _sample_strings(case, *, runtime_only: bool = False) -> str:
    kinds = {
        "domain": "FQDN", "sample_ip": "IP", "sample_url": "URL", "sample_path": "Ruta de archivo",
        "registry_path": "Registro", "tool_string": "Herramienta", "command_flag": "Opción observada", "mutex": "Mutex",
        "runtime_marker": "Marca de runtime o empaquetado observada",
    }
    lines = []
    for kind, label in kinds.items():
        if runtime_only and kind != "runtime_marker":
            continue
        matches = [(item, fact) for item, fact in _all(case) if item.source == "sample" and fact.kind == kind]
        matches.sort(key=lambda pair: not pair[1].reference.startswith("Copia descomprimida"))
        lines.extend(f"- {label}: {fact.value} · {_reference(item, fact)}" for item, fact in matches[:4])
    if runtime_only:
        lead = ("Marcas de runtime o empaquetado. Son cadenas observadas, sin atribución de familia ni C2."
                if lines else "No se encontraron marcas reconocidas de runtime o empaquetado.")
    else:
        lead = ("Cadenas candidatas extraídas. Una cadena por sí sola no demuestra uso, C2 ni familia."
                if lines else "No se encontraron cadenas de estas categorías en las muestras analizadas.")
    return "\n".join([lead, *lines, *_packing_notes(case)])


def _sample_structure(samples, *, compare: bool, copy_only: bool = False) -> str:
    lines = ["Comparación estática del PE" if compare else "Estructura del PE"]
    for sample in samples:
        original = [fact for fact in sample.observations
                    if not fact.reference.startswith(("Copia descomprimida", "Miembro SHA-256 "))]
        copies = [fact for fact in original if fact.kind == "unpacked_sha256"]
        origin_rows = [] if copy_only else [(sample.name, sample.sha256, "Muestra original", original)]
        if compare or copy_only:
            for copy in copies:
                prefix = f"Copia descomprimida SHA-256 {copy.value} · "
                rows = [fact for fact in sample.observations if fact.reference.startswith(prefix)]
                name = next((fact.value for fact in rows if fact.kind == "unpacked_name"), "Copia descomprimida")
                origin_rows.append((name, copy.value, copy.reference, rows))
        else:
            members = {}
            for fact in sample.observations:
                if fact.reference.startswith("Miembro SHA-256 "):
                    digest = fact.reference.partition(" · ")[0].removeprefix("Miembro SHA-256 ")
                    members.setdefault(digest, []).append(fact)
            for digest, rows in members.items():
                if any(fact.kind == "file_type" and fact.value == "PE" for fact in rows):
                    name = next((fact.value for fact in rows if fact.kind == "sample_member"), "Carga PE recuperada")
                    origin_rows.append((name, digest, "Derivado de la evidencia", rows))
        entropies, entries = [], []
        for name, digest, provenance, rows in origin_rows:
            lines.append(f"\n{name} · SHA-256 {digest} · {provenance}")
            points = [fact for fact in rows if fact.kind in {"pe_entry_point", "pe_entry_section"}]
            entries.append(next((fact.value for fact in points if fact.kind == "pe_entry_point"), None))
            for fact in points:
                label = "Entry point (RVA)" if fact.kind == "pe_entry_point" else "Sección del entry point"
                _, _, reference = fact.reference.partition(" · ")
                lines.append(f"- {label} · {fact.value} · {reference or fact.reference}")
            sections = [fact for fact in rows if fact.kind == "pe_section"]
            parsed = (fact.value.partition(", entropía ") for fact in sections)
            entropies.append({name: detail.partition(", RVA ")[0] for name, separator, detail in parsed if separator})
            if not sections:
                lines.append("Sin secciones PE verificadas para este archivo.")
            for fact in sections[:16]:
                _, _, reference = fact.reference.partition(" · ")
                lines.append(f"- {fact.value} · {reference or fact.reference}")
            if len(sections) > 16:
                lines.append(f"Se muestran 16 de {len(sections)} secciones. El resto figura en el inventario.")
        if (compare or copy_only) and not copies:
            lines.append("Falta una copia descomprimida vinculada por SHA-256 para verificar su estructura.")
        if compare and len(entropies) == 2 and all(entropies):
            original_sections, derived_sections = entropies
            removed = sorted(original_sections.keys() - derived_sections.keys())
            added = sorted(derived_sections.keys() - original_sections.keys())
            lines.append("\nCambios observados en las secciones.")
            if all(entries) and entries[0] != entries[1]:
                lines.append(f"- Entry point (RVA) · {entries[0]} → {entries[1]}")
            lines.append(f"- Solo en el original · {', '.join(removed) or 'ninguna'}")
            lines.append(f"- Solo en la copia · {', '.join(added) or 'ninguna'}")
            for name in sorted(original_sections.keys() & derived_sections.keys())[:16]:
                if original_sections[name] != derived_sections[name]:
                    lines.append(f"- {name} · entropía {original_sections[name]} → {derived_sections[name]} bits/byte")
    lines.append("\nLas cadenas que sigan comprimidas o cifradas pueden quedar fuera del análisis estático. "
                 "Los cambios en el punto de entrada, las secciones y la entropía no confirman ejecución, C2 ni familia.")
    return "\n".join(lines)


def _sample_yara(samples) -> str:
    rows = _all(samples)
    results = [(item, fact) for item, fact in rows if fact.kind == "yara_scan"]
    matches = [(item, fact) for item, fact in rows if fact.kind == "yara_match"]
    lines = ["YARA · resultados en las muestras seleccionadas"]
    lines.extend(f"- {fact.value} coincidencias registradas · {_reference(item, fact)}" for item, fact in results)
    lines.extend(f"- Regla {fact.value} · {_reference(item, fact)}" for item, fact in matches[:12])
    if not results and not matches:
        notes = dict.fromkeys(note for item in samples for note in item.limitations if "YARA" in note)
        lines.extend(notes or ["No hay una evaluación YARA registrada para estas muestras."])
    return "\n".join(lines)


def _sample_imports(case) -> str:
    rows = _all(case)
    imports = [(item, fact) for item, fact in rows if fact.kind == "pe_import" and "!" in fact.value]
    exports = [(item, fact) for item, fact in rows if fact.kind == "re_import"]
    capabilities = [(item, fact) for item, fact in rows if fact.kind == "sample_capability"]
    lines = ["APIs observadas en la tabla de importaciones del PE." if imports
             else "La inspección estática no recuperó APIs de la tabla de importaciones del PE."]
    # Mostrar primero las APIs que sustentan capacidades, conservando procedencia y biblioteca.
    signals = {name for _, fact in capabilities for name in fact.reference.split("Imports PE: ")[-1].split(", ")}
    imports.sort(key=lambda pair: pair[1].value.split("!", 1)[1] not in signals)
    groups = {}
    for item, fact in imports[:100]:
        dll, name = fact.value.split("!", 1)
        origin = fact.reference.split(" · PE tabla de importaciones", 1)[0]
        groups.setdefault((item.name, item.sha256[:12], origin, dll), []).append(name)
    lines.extend(f"- {dll} · {', '.join(names)} · {filename} ({digest}…) · {origin}"
                 for (filename, digest, origin, dll), names in groups.items())
    if len(imports) > 100:
        lines.append(f"Se muestran 100 de {len(imports)} importaciones. El inventario contiene el resto.")
    for item, fact in capabilities[:16]:
        origin, _, apis = fact.reference.rpartition(" · Imports PE: ")
        if apis:
            lines.append(f"- {fact.value} · {apis} · {item.name} · {origin}")
    lines.extend(f"- Importación declarada en exportación · {fact.value} · {_reference(item, fact)}"
                 for item, fact in exports[:12])
    if any(fact.kind == "packer" and fact.value == "UPX" for _, fact in rows):
        lines.append("En un PE con UPX, el stub puede reservar memoria, cambiar protecciones y resolver funciones "
                     "para restaurar el programa. Otras APIs visibles pueden coexistir con las del stub. "
                     "La tabla por sí sola no permite atribuir cada llamada al programa interno.")
    lines.extend(note for note in _packing_notes(case) if note.startswith("Copia descomprimida"))
    lines.append("Las importaciones indican funciones disponibles para el binario. Confirmar su uso requiere "
                 "referencias en el código o telemetría de ejecución.")
    return "\n".join(lines)


_MALWARE_FIELD = (
    (r"\b(?:remitente|sender|sent the attachment|direccion de correo)\b",
     {"mail_sender_address", "mail_sender_domain"}, "Remitente declarado en From",
     "La cabecera From puede suplantarse. Para verificar el remitente, contrasta Received y Authentication-Results."),
    (r"\b(?:username|nombre de usuario|cuenta incrustada)\b",
     {"sample_account"}, "Cuentas candidatas cotejadas en la muestra",
     "Para verificar una cuenta codificada sin etiqueta, revisa la tabla de cuentas y sus referencias en el componente recuperado."),
    (r"\b(?:actor|grupo (?:atacante|responsable)|threat group)\b",
     {"sample_actor"}, "Atribución declarada por inteligencia externa cotejada por hash",
     "La atribución del caso requiere una fuente de inteligencia y evidencia independiente."),
    (r"\b(?:console|consola|mensaje sospechoso|aviso al usuario)\b",
     {"sample_console_string"}, "Texto de advertencia observado en bytes recuperados",
     "Para confirmar qué se mostró y en qué momento, coteja una salida de consola del entorno de análisis."),
    (r"\b(?:driver|controlador|diskcryptor)\b",
     {"sample_driver_intel", "sample_driver"}, "Controladores identificados",
     "Para probar la carga o una modificación del disco, contrasta eventos de carga de drivers y una imagen de disco."),
    (r"\b(?:scheduled tasks?|tasks? created|tareas?|persistencia|persistence)\b",
     {"sample_task"}, "Nombres o plantillas de tareas en cadenas de creación",
     "Para confirmar que se registraron en el host, revisa Security 4698 o el registro operativo de Task Scheduler."),
    (r"\b(?:dropped|droppe\w*|deposit\w*|soltad\w*|archivos? (?:arrojad\w*|cread\w*|escrit\w*|solto|arrojo)|"
     r"(?:solto|arrojo) (?:un |el )?archivo)\b",
     {"sample_filename", "sample_driver", "sample_first_written"}, "Archivos candidatos según el análisis de la muestra",
     "Los offsets de cadenas no indican el orden de creación. Verifica la primera escritura con Sysmon 11 o una traza de sandbox."),
)


def _malware_field(case, intent, focus_pid):
    rows = [(item, fact) for item, fact in _all(case) if item.source == "sample"]
    if not rows:
        return None
    mapping = bool(re.search(r"\b(?:mitre|att&ck|sub.?technique|subtecnica|tecnica)\b", intent))
    lines = []

    def brief(item, fact):
        parts = fact.reference.split(" · ")
        trail = [parts[0][:28] + "…" if parts[0].startswith("Miembro SHA-256 ") else parts[0]]
        trail.extend(part for part in parts[1:] if part.startswith((
            "cadena ", "literal ", "fuente externa", "strings", "Extractor Python", "Local", "WSL",
        )))
        return f"{item.name} · " + " · ".join(trail)
    if mapping and re.search(r"\b(?:web protocols?|protocolos? web|https?|c2)\b", intent):
        lines.append("T1071.001 — Web Protocols. Para atribuirlo al caso hace falta una sesión web de C2 vinculada a la muestra o al proceso.")
    if mapping and re.search(r"\b(?:firmware|mbr|bootloader|arranque|booting)\b", intent):
        lines.append("T1495 — Firmware Corruption. Verifica el componente de arranque afectado. "
                     "Si la evidencia demuestra borrado o corrupción de estructuras de disco como el MBR, evalúa T1561.002.")
    for pattern, kinds, title, limit in _MALWARE_FIELD:
        if not re.search(pattern, intent):
            continue
        found = [(item, fact) for item, fact in rows if fact.kind in kinds]
        if kinds == {"sample_task"} and mapping:
            state = "Compatible con las cadenas de creación de tareas recuperadas" if found else "Referencia para tareas programadas de Windows"
            lines.append(f"T1053.005 — Scheduled Task. {state}.")
        if "sample_first_written" in kinds:
            if first := next((pair for pair in found if pair[1].kind == "sample_first_written"), None):
                item, fact = first
                lines.append(f"{fact.value} · Primera escritura documentada externamente · {brief(item, fact)}")
                lines.append("La secuencia de escritura en el host requiere telemetría.")
                continue
            found = [pair for pair in found if pair[1].kind == "sample_filename"]
        if "sample_driver_intel" in kinds:
            verified = [pair for pair in found if pair[1].kind == "sample_driver_intel"]
            found = verified or found
            if verified:
                lines.append(", ".join(dict.fromkeys(fact.value for _, fact in verified)))
        found = list({fact.value.casefold(): (item, fact) for item, fact in reversed(found)}.values())[::-1]
        if found and kinds in ({"sample_account"}, {"sample_actor"}):
            lines.append(", ".join(fact.value for _, fact in found[:6]))
        if kinds == {"sample_task"} and found:
            named = [fact.value for _, fact in found if "%" not in fact.value]
            templates = [fact.value for _, fact in found if "%" in fact.value]
            if named:
                lines.append("Tareas con nombre fijo: " + ", ".join(named))
            if templates:
                lines.append("Plantillas dinámicas: " + ", ".join(templates))
        if found:
            lines.append(title + "\n" + "\n".join(
                f"- {fact.value} · {'Observado' if fact.certainty == 'observed' else 'Inferido'} · {brief(item, fact)}"
                for item, fact in found[:6]))
        else:
            lines.append(f"{title} · sin observaciones verificables.")
        lines.append(limit)
    if lines and re.search(r"\b(?:familia|family)\b", intent):
        family = [(item, fact) for item, fact in rows if fact.kind == "malware_family"]
        lines.extend(f"Familia candidata: {fact.value} · {_reference(item, fact)}" for item, fact in family[:3])
        if not family:
            lines.append("Familia sin atribución verificable. Contrasta las huellas de los componentes con inteligencia o YARA local.")
    return CaseAnswer("\n\n".join(lines), "field", focus_pid) if lines else None


def _elf_field(case, query, focus_pid):
    images = [item for item in case if any(f.kind == "elf_format" for f in item.observations)]
    if not images:
        return None
    intents = (
        ("elf_entry", r"entry point|punto de entrada"),
        ("elf_exec_sections", r"(sections?|secciones).*?(execut|ejecut)|(?:execut|ejecut).*?(sections?|secciones)"),
        ("elf_selfpath", r"absolute path|ruta absoluta"),
        ("elf_delete", r"(?:delet|elimin|borr).*?(?:original|ejecutado)|original.*?(?:delet|elimin|borr)"),
        ("elf_decoder", r"(?:address|direccion).*?(?:decryp|descifr|desencript)"),
        ("elf_stack", r"(technique|tecnica|almacen|store).*?(?:strings|cadenas)"),
        ("linux_shell_init", r"terminal session|sesion.*terminal|inici.*terminal|\.bashrc"),
        ("linux_user_copy", r"(?:copi|copies|dropped).*?(?:usuario|root|user|binari)|(?:usuario|root|user).*?(?:binari|copi)"),
        ("linux_c2_domain", r"(?:c2|command.and.control|mando y control).*?(?:domain|dominio)|(?:domain|dominio).*?(?:c2|control)"),
    )
    for kind, pattern in intents:
        if not re.search(pattern, query):
            continue
        rows = []
        for item in images:
            for fact in item.observations:
                if fact.kind != kind:
                    continue
                value = fact.value
                base = re.search(r"(?:image base|base de (?:la )?imagen|base)\s*(?:is|es|de|=|:)?\s*(0x[0-9a-f]{1,16})", query)
                if base and kind in {"elf_entry", "elf_decoder"}:
                    origin = fact.reference.partition(" · ELF local · ")[0]
                    linked = next((f for f in item.observations if f.kind == "elf_base"
                                   and f.reference.startswith(origin + " · ELF local · ")), None)
                    if linked is None:
                        continue
                    value = hex(int(value, 16) + int(base[1], 16) - int(linked.value, 16))
                status = "Observado" if fact.certainty == "observed" else "Inferido"
                rows.append(f"- {value} · {status} · {_reference(item, fact)}")
        if rows or len(images) == len(case):
            return CaseAnswer(ELF_LABELS[kind] + "\n" + "\n".join(rows or [
                "Sin coincidencias verificables en la inspección estática ELF."
            ]), "field", focus_pid)
    return None
