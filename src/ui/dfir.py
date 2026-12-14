"""Espacio de caso local para Blue Team."""

import json
import os
import tempfile
from dataclasses import asdict, replace
from pathlib import Path

import streamlit as st

from src.agents.blue_team_case import add_case_evidence, answer_case, memory_plugins_for_question, render_case_report
from src.privacy.aegisdoc import AegisDoc
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_environment, load_profile
from src.tools.endpoint_image import analyze_endpoint_image
from src.tools.capture_forensics import analyze_capture
from src.tools.dfir_evidence import EvidenceBuilder, clean_text
from src.tools.dfir_native import tool_inventory
from src.tools.memory_forensics import (
    DEFAULT_DUMP_PLUGINS, INITIAL_DUMP_PLUGINS, analyze_memory_dump, memory_diagnostics, parse_volatility, register_memory_dump,
    resolve_local_path,
)
from src.tools.pcap_ingestor import ForensicInputError, MAX_EVIDENCE_BYTES
from src.tools.reverse_exports import MAX_REVERSE_EXPORT_BYTES, REVERSE_TOOLS
from src.tools.sample_forensics import MAX_YARA_BYTES, analyze_sample
from src.tools.sample_intelligence import sample_hash_inventory
from src.ui.design import page_intro, panel_title


def _clear_case() -> None:
    for key in ("dfir_sources", "dfir_history", "dfir_pid", "dfir_question", "dfir_disk", "dfir_upload",
                "dfir_memory_attempts", "dfir_dump_path"):
        st.session_state.pop(key, None)
    st.session_state["dfir_generation"] = st.session_state.get("dfir_generation", 0) + 1


def _local_root():
    configured = os.environ.get("DFIR_LOCAL_ROOT")
    if configured:
        return resolve_local_path(configured)
    if st.get_option("server.address") in ("127.0.0.1", "::1", "localhost"):
        return None
    raise ForensicInputError("Para abrir rutas locales, inicia Streamlit en 127.0.0.1 o configura DFIR_LOCAL_ROOT.")


def _run_memory_plugins(case, plugins):
    dump = st.session_state.get("dfir_disk")
    uploaded = st.session_state.get("dfir_upload")
    attempted = st.session_state.get("dfir_memory_attempts", ())
    pending = tuple(plugin for plugin in dict.fromkeys(plugins) if plugin not in attempted)
    if not pending or (dump is None and uploaded is None):
        return case
    symbols = load_environment().get("DFIR_SYMBOLS_DIR")
    status = st.status("Analizando el volcado de memoria…", expanded=True)
    original = uploaded[0] if uploaded else dump.evidence()
    options = {
        "symbols": Path(symbols) if symbols else None, "plugins": pending,
        "progress": lambda plugin: status.write(f"windows.{plugin}"),
        "tool_progress": status.write, "timeout": st.session_state.get("dfir_memory_timeout"),
    }
    try:
        if uploaded:
            with tempfile.TemporaryDirectory(prefix="sovereignsec-upload-") as directory:
                path = Path(directory) / "upload.mem"
                path.write_bytes(uploaded[1])
                result = replace(analyze_memory_dump(path, **options), name=original.name)
        else:
            result = analyze_memory_dump(dump, **options)
    except (ForensicInputError, OSError) as error:
        reason = str(error) if isinstance(error, ForensicInputError) else "No se pudo acceder al volcado o al entorno de análisis."
        result = replace(original, limitations=(f"{reason} Revisa el acceso o aporta una exportación JSON/TSV.",))
    st.session_state["dfir_memory_attempts"] = (*attempted, *pending)
    for note in memory_diagnostics(result):
        status.write(note)
    previous = next((item for item in case if item.sha256 == original.sha256 and item.disk_backed), None)
    if previous is not None:
        plugin_prefixes = tuple(f"windows.{plugin}." for plugin in pending)
        prior_notes = tuple(note for note in previous.limitations
                            if not note.startswith((*plugin_prefixes, "La ruta de símbolos")))
        result = replace(result, observations=tuple(dict.fromkeys((*previous.observations, *result.observations))),
                         limitations=tuple(dict.fromkeys((*prior_notes, *result.limitations))))
    updated = tuple(item for item in case if not (item.sha256 == original.sha256 and item.disk_backed))
    case = add_case_evidence(updated, result)
    st.session_state["dfir_sources"] = case
    if result.observations:
        status.update(label="Análisis de memoria finalizado", state="complete", expanded=False)
    else:
        status.update(label="Análisis de memoria sin observaciones", state="error", expanded=True)
    return case


def show_dfir_case(profile=None) -> None:
    page_intro("Caso Blue Team", "Reúne las fuentes del caso, consulta los hallazgos y genera el informe forense.")
    generation = st.session_state.get("dfir_generation", 0)
    case = st.session_state.get("dfir_sources", ())
    with st.container(key="blue_panel", border=True):
        with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
            panel_title("folder_open", "Evidencias del caso")
            st.button("Limpiar caso", on_click=_clear_case, key="dfir_clear", icon=":material/restart_alt:")
        with st.expander("Añadir evidencia", expanded=not case, icon=":material/add_circle:"):
            with st.form("dfir_ingestion", border=False):
                network, ram, samples, disk = st.tabs(("Red", "Memoria", "Muestras", "Imagen de disco"))
                with network:
                    capture = st.file_uploader("Captura de red (.pcap o .pcapng)", type=["pcap", "pcapng"],
                                               key=f"dfir_capture_{generation}")
                    stream_mib = st.selectbox("Límite por mensaje TCP (MiB)", (0.5, 1, 2, 4), index=2, key="dfir_stream_mib")
                with ram:
                    memory = st.file_uploader("Volcado de memoria (.mem o .vmem, hasta 25 MiB)", type=["mem", "vmem"],
                                              key=f"dfir_memory_{generation}")
                    dump_path = st.text_input("Ruta local de un volcado grande (.mem o .vmem)", key=f"dfir_dump_path_{generation}")
                    st.caption("El análisis empieza con windows.info y selecciona otros plugins según la consulta.")
                    memory_exports = st.file_uploader(
                        "Exportaciones de Volatility 3 (JSON o TSV)", type=["json", "tsv", "txt"],
                        accept_multiple_files=True, key=f"dfir_memory_exports_{generation}",
                        help="Se detecta el plugin por las columnas o el nombre del archivo, por ejemplo windows.netscan.tsv.",
                    )
                with samples:
                    sample = st.file_uploader("Muestra para análisis estático", key=f"dfir_sample_{generation}")
                    zip_password = st.text_input("Contraseña del ZIP (opcional)", type="password",
                                                 key=f"dfir_zip_password_{generation}")
                    with st.expander("Archivos complementarios · opcional"):
                        intelligence = st.file_uploader("Indicadores de inteligencia por hash (JSON)", type=["json"],
                                                        key=f"dfir_sample_intel_{generation}")
                        copy = st.file_uploader("Copia descomprimida", key=f"dfir_unpacked_{generation}")
                        reverse_uploads = {
                            tool: st.file_uploader(f"Exportación JSON de {tool}", type=["json"],
                                                  key=f"dfir_{tool.lower()}_{generation}")
                            for tool in REVERSE_TOOLS
                        }
                        rules = st.file_uploader("Reglas YARA locales", type=["yar", "yara"], key=f"dfir_yara_{generation}")
                with disk:
                    image_path = st.text_input("Ruta local de imagen lógica (.ad1)", key=f"dfir_image_{generation}")
                st.caption("Puedes combinar archivos de varias pestañas antes de incorporarlos.")
                ingest = st.form_submit_button("Incorporar archivos", type="primary", icon=":material/add:")
        with st.expander("Entorno de análisis", icon=":material/tune:"):
            st.caption(f"Perfil {profile or 'full'} · Puedes cambiarlo en Auditoría.")
            if st.button("Detectar herramientas locales y de Kali", key="dfir_tools"):
                with st.spinner("Comprobando herramientas disponibles…"):
                    st.session_state["dfir_inventory_tools"] = tool_inventory()
            if inventory := st.session_state.get("dfir_inventory_tools"):
                st.dataframe([{"Herramienta": tool, "Entorno": location} for tool, location in inventory.items()],
                             hide_index=True, width="stretch")
        if ingest:
            try:
                if not (capture or memory or memory_exports or sample or dump_path.strip() or image_path.strip()):
                    raise ForensicInputError("Selecciona al menos un archivo de evidencia.")
                if memory is not None and dump_path.strip():
                    raise ForensicInputError("Selecciona un volcado .mem o .vmem por carga o por ruta local.")
                if sample is None and (rules or copy or intelligence or any(reverse_uploads.values())):
                    raise ForensicInputError("Adjunta la muestra original junto a sus archivos complementarios.")
                with st.status("Extrayendo observaciones…") as status:
                    if image_path.strip():
                        case = add_case_evidence(case, analyze_endpoint_image(image_path.strip(), root=_local_root()))
                    if capture is not None:
                        case = add_case_evidence(case, analyze_capture(
                            capture.read(MAX_EVIDENCE_BYTES + 1), capture.name,
                            stream_bytes=int(stream_mib * 1024 * 1024),
                            progress=status.write,
                        ))
                    if memory is not None:
                        raw = memory.read(MAX_EVIDENCE_BYTES + 1)
                        source = replace(EvidenceBuilder("memory", memory.name, raw).finish(), disk_backed=True)
                        if not any(item.sha256 == source.sha256 and item.disk_backed for item in case):
                            case = add_case_evidence(case, source)
                    for export in memory_exports:
                        case = add_case_evidence(case, parse_volatility(export.read(MAX_EVIDENCE_BYTES + 1), export.name))
                    if sample is not None:
                        yara_data = rules.read(MAX_YARA_BYTES + 1) if rules is not None else None
                        exports = {tool: export.read(MAX_REVERSE_EXPORT_BYTES + 1)
                                   for tool, export in reverse_uploads.items() if export is not None}
                        case = add_case_evidence(case, analyze_sample(
                            sample.read(MAX_EVIDENCE_BYTES + 1), sample.name, rules_text=yara_data,
                            unpacked_data=copy.read(MAX_EVIDENCE_BYTES + 1) if copy is not None else None,
                            unpacked_filename=copy.name if copy is not None else None,
                            reverse_exports=exports, native_upx=load_environment().get("DFIR_NATIVE_UPX") == "1",
                            zip_password=zip_password or None,
                            intelligence=intelligence.read(256 * 1024 + 1) if intelligence else None,
                            progress=status.write,
                        ))
                    if dump_path.strip():
                        with st.spinner("Verificando la huella del volcado sin cargarlo en RAM…"):
                            dump = register_memory_dump(dump_path.strip(), root=_local_root())
                        if not any(item.sha256 == dump.sha256 and item.disk_backed for item in case):
                            case = add_case_evidence(case, dump.evidence())
            except ForensicInputError as error:
                st.error(str(error))
            except OSError:
                st.error("No se pudo leer el archivo o ejecutar el analizador local.")
            else:
                if dump_path.strip():
                    st.session_state["dfir_disk"] = dump
                    st.session_state.pop("dfir_upload", None)
                elif memory is not None:
                    st.session_state["dfir_upload"] = (source, raw)
                    st.session_state.pop("dfir_disk", None)
                if dump_path.strip() or memory is not None:
                    st.session_state.pop("dfir_memory_attempts", None)
                st.session_state["dfir_sources"] = case
                st.session_state["dfir_generation"] = generation + 1
                st.rerun()

    downloads = st.container()
    retry_plugins = ()
    has_dump = "dfir_disk" in st.session_state or "dfir_upload" in st.session_state
    if has_dump:
        if st.session_state.get("dfir_mode") != "report":
            downloads.button("Preparar informe forense", key="dfir_prepare_report",
                             on_click=st.session_state.update, args=({"dfir_mode": "report"},))
        with st.expander("Opciones de memoria"):
            st.number_input("Plazo por plugin (segundos)", 30, 900, 300, step=30, key="dfir_memory_timeout")
            if st.button("Reintentar análisis de memoria", key="dfir_retry_memory"):
                retry_plugins = st.session_state.pop("dfir_memory_attempts", ())
    with st.container(key="blue_questions", border=True):
        panel_title("forum", "Consultas del caso")
        mode = st.selectbox("Modo de respuesta", ["auto", "field", "report"], key="dfir_mode",
                            format_func={"auto": "Automático", "field": "Campo", "report": "Informe forense"}.__getitem__)
        question = st.chat_input("Pregunta sobre el caso", key="dfir_question", max_chars=2000)
    report_preview = st.container()
    history = st.session_state.get("dfir_history", [])
    case = _run_memory_plugins(case, (*INITIAL_DUMP_PLUGINS, *retry_plugins,
                                      *memory_plugins_for_question(question or "", mode)))
    if question:
        settings = load_environment()
        llm = (LLMClient(load_profile(profile, environ=settings), environ=settings, timeout=5)
               if case and settings.get("LLM_PROVIDER", "ollama") == "ollama" else None)
        answer = answer_case(case, question, mode=mode, focus_pid=st.session_state.get("dfir_pid"), llm=llm)
        st.session_state["dfir_pid"] = answer.focus_pid
        history = [*history, (clean_text(AegisDoc(), question), answer)][-20:]
        st.session_state["dfir_history"] = history

    if case:
        report = render_case_report(case)
        with downloads:
            total_obs = sum(len(source.observations) for source in case)
            metrics = st.columns(2)
            metrics[0].metric("Fuentes incorporadas", len(case))
            metrics[1].metric("Observaciones totales", total_obs)
            st.dataframe(
                [
                    {
                        "Fuente": source.source,
                        "Archivo": source.name,
                        "SHA-256": source.sha256,
                        "Observaciones": len(source.observations),
                    }
                    for source in case
                ],
                hide_index=True,
            )
            with st.container(horizontal=True):
                if not has_dump or set(DEFAULT_DUMP_PLUGINS).issubset(st.session_state.get("dfir_memory_attempts", ())):
                    st.download_button(
                        "Descargar informe forense", report, "informe-blue-team.md", "text/markdown", key="dfir_active_report",
                    )
                st.download_button(
                    "Descargar inventario saneado",
                    json.dumps([asdict(source) for source in case], ensure_ascii=False, indent=2),
                    "caso-blue-team.json", "application/json", key="dfir_inventory",
                )
                if hashes := sample_hash_inventory(case):
                    st.download_button("Descargar huellas de muestras",
                                       json.dumps(hashes, ensure_ascii=False, indent=2),
                                       "huellas-blue-team.json", "application/json", key="dfir_sample_hashes")
            for item in case:
                if item.source == "memory" and item.disk_backed and not item.observations:
                    st.warning(f"{item.name} · El análisis de memoria no produjo observaciones.")
                    for note in memory_diagnostics(item):
                        st.text(note)
        if mode == "report":
            report_preview.markdown(report)

    for index, (prompt, answer) in enumerate(history):
        with st.chat_message("user"):
            st.text(prompt)
        with st.chat_message("assistant"):
            if answer.mode == "report":
                st.markdown(answer.text)
                st.download_button("Descargar informe", answer.text, "informe-blue-team.md", "text/markdown",
                                   key=f"dfir_report_{index}")
            else:
                st.code(answer.text, language="text", wrap_lines=True)
