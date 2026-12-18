"""Consola local de SovereignSec AI: anonimización con AegisDoc/AegisAgent, Blue Team, Red Team, AI Safety y GRC."""

from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, cast

import streamlit as st

if not __package__:
    # El lanzador de Streamlit agrega el directorio del script, no la raíz del proyecto.
    project_root = str(Path(__file__).resolve().parents[2])
    if project_root not in sys.path:
        sys.path.insert(0, project_root)

from src.agents._common import AgentRuntime
from src.agents.aegis_agent import run_aegis_agent
from src.memory.chroma_store import ChromaStore
from src.memory.session_store import SessionStoreError
from src.privacy.aegisdoc import AegisDoc
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_profile
from src.state.security_state import ProfileType, SecurityState
from src.ui.ai_safety import show_ai_safety
from src.ui.design import masthead, page_intro, panel_title, profile_details
from src.ui.dfir import show_dfir_case
from src.ui.grc import show_grc
from src.ui.red_team import show_red_team

_AEGISDOC_EXTENSIONS = [
    "pdf",
    "docx",
    "txt",
    "log",
    "md",
    "csv",
    "json",
    "yaml",
    "yml",
    "xml",
    "conf",
    "cfg",
    "ini",
    "env",
    "py",
    "sh",
    "ps1",
]
_MAX_DOC_BYTES = 15 * 1024 * 1024  # 15 MiB


def _configure_tesseract(pytesseract_mod) -> str | None:
    """Ubica el binario de Tesseract en Windows o PATH y configura pytesseract."""
    if pytesseract_mod is None:
        return None

    candidates: list[Path] = []
    env_cmd = os.environ.get("TESSERACT_CMD", "").strip()
    if env_cmd:
        candidates.append(Path(env_cmd))

    which_cmd = shutil.which("tesseract")
    if which_cmd:
        candidates.append(Path(which_cmd))

    candidates.extend(
        [
            Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
            Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
        ]
    )

    for candidate in candidates:
        if candidate.is_file():
            pytesseract_mod.pytesseract.tesseract_cmd = str(candidate)
            return str(candidate)
    return None


def _ocr_image_bytes(image_bytes: bytes) -> str:
    """Extrae texto por OCR desde bytes de imagen usando Pillow + pytesseract si están disponibles."""
    try:
        from PIL import Image, ImageOps
        import pytesseract
    except ImportError:
        return ""

    if not _configure_tesseract(pytesseract):
        return ""

    try:
        img = Image.open(BytesIO(image_bytes))
        gray = ImageOps.grayscale(img)
    except Exception:
        return ""

    for lang in ("spa+eng", "eng", None):
        try:
            text = (
                pytesseract.image_to_string(gray, lang=lang).strip()
                if lang
                else pytesseract.image_to_string(gray).strip()
            )
            if text:
                return text
        except Exception:
            continue
    return ""


def _extract_docx_text(raw: bytes) -> tuple[str, list[str]]:
    notes: list[str] = []
    try:
        from docx import Document
    except ImportError:
        return "", ["Instala `python-docx` para extraer texto de archivos .docx."]

    doc = Document(BytesIO(raw))
    parts: list[str] = []
    for paragraph in doc.paragraphs:
        if paragraph.text.strip():
            parts.append(paragraph.text.strip())
    for table in doc.tables:
        for row in table.rows:
            cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            if cells:
                parts.append(" | ".join(cells))
    return "\n".join(parts), notes


def _extract_pdf_text(raw: bytes, *, force_ocr: bool = False) -> tuple[str, list[str]]:
    """Extrae texto de PDF (nativo y/o OCR vía PyMuPDF si está escaneado)."""
    notes: list[str] = []
    pages_text: list[str] = []

    try:
        import pymupdf

        doc = pymupdf.open(stream=raw, filetype="pdf")
        ocr_used = 0
        for idx, page in enumerate(doc, start=1):
            native = (page.get_text("text") or "").strip()
            if native and not force_ocr:
                pages_text.append(f"--- Página {idx} ---\n{native}")
            else:
                pix = page.get_pixmap(dpi=250)
                ocr_txt = _ocr_image_bytes(pix.tobytes("png"))
                if ocr_txt:
                    ocr_used += 1
                    pages_text.append(f"--- Página {idx} (OCR) ---\n{ocr_txt}")
                elif native:
                    pages_text.append(f"--- Página {idx} ---\n{native}")
        doc.close()
        if ocr_used:
            notes.append(f"OCR aplicado en {ocr_used} página(s) del PDF.")
        if not pages_text:
            notes.append("No se pudo extraer texto ni OCR del PDF (revisa Tesseract o la calidad del escaneo).")
        return "\n\n".join(pages_text), notes
    except ImportError:
        pass

    try:
        from pypdf import PdfReader

        reader = PdfReader(BytesIO(raw))
        for idx, page in enumerate(reader.pages, start=1):
            txt = (page.extract_text() or "").strip()
            if txt:
                pages_text.append(f"--- Página {idx} ---\n{txt}")
        if pages_text:
            notes.append("Texto extraído con pypdf (instala `pymupdf` para renderizar páginas y aplicar OCR).")
            return "\n\n".join(pages_text), notes
    except Exception:
        pass

    notes.append("Instala `pymupdf` (y `pytesseract` + `Pillow` para OCR en PDFs escaneados) para procesar PDFs.")
    return "", notes


def _extract_uploaded_document(raw: bytes, filename: str, *, force_ocr: bool = False) -> tuple[str, list[str]]:
    suffix = Path(filename).suffix.lower()
    if suffix == ".docx":
        return _extract_docx_text(raw)
    if suffix == ".pdf":
        return _extract_pdf_text(raw, force_ocr=force_ocr)
    return raw.decode("utf-8", errors="replace"), []


def _clear_aegisdoc_state() -> None:
    st.session_state["aegis_upload_gen"] = st.session_state.get("aegis_upload_gen", 0) + 1
    for key in ("aegis_paste_text", "aegis_last_result"):
        st.session_state.pop(key, None)


def _parse_aegis_artifact(agent_state: SecurityState) -> dict[str, Any]:
    raw_artifact = (agent_state.get("artifacts") or {}).get("aegis_agent")
    if isinstance(raw_artifact, str):
        try:
            parsed = json.loads(raw_artifact)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    if isinstance(raw_artifact, dict):
        return dict(raw_artifact)
    return {}


def _render_redaction_output(
    agent_state: SecurityState,
    sensitivity: str,
    source_label: str,
    output_name: str,
    extraction_notes: list[str],
    extracted_preview: str,
) -> None:
    st.divider()
    st.subheader(f"Resultado de anonimización · {source_label}", anchor=False)

    sanitized_text = str(agent_state.get("sanitized_context", ""))
    contains_sensitive = bool(agent_state.get("contains_sensitive_data", False))
    redaction_log = list(agent_state.get("redaction_log") or [])
    agent_artifact = _parse_aegis_artifact(agent_state)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Datos sensibles detectados", "Sí" if contains_sensitive else "No")
    m2.metric("Clasificación", sensitivity)
    m3.metric("Reglas / registros", len(redaction_log))
    m4.metric("Candidatos evaluados (IA)", int(agent_artifact.get("candidates_evaluated", 0)))

    if agent_artifact:
        mode_lbl = "LLM local + heurística" if agent_artifact.get("llm_enabled") else "Heurística local (sin LLM)"
        st.caption(f"Modo AegisAgent: **{mode_lbl}**")

    for note in extraction_notes:
        st.caption(f"Nota de extracción: {note}")

    st.download_button(
        "Descargar documento anonimizado",
        data=sanitized_text.encode("utf-8"),
        file_name=output_name,
        mime="text/plain",
        type="primary",
        key="aegis_download_sanitized",
    )

    st.markdown("**Bitácora de redacciones (AegisDoc + AegisAgent)**")
    if redaction_log:
        for entry in redaction_log:
            st.text(f"• {entry}")
    else:
        st.info("No se detectaron coincidencias con las reglas actuales de AegisDoc.")

    redacted_entities = list(agent_artifact.get("redacted_entities") or [])
    preserved_entities = list(agent_artifact.get("preserved_entities") or [])
    if redacted_entities or preserved_entities:
        with st.expander("Decisiones contextuales de AegisAgent", expanded=False):
            if redacted_entities:
                st.markdown("**Entidades anonimizadas**")
                for item in redacted_entities:
                    st.text(f"• {item}")
            if preserved_entities:
                st.markdown("**Entidades / términos conservados (no PII)**")
                for item in preserved_entities:
                    st.text(f"• {item}")

    st.markdown("**Contenido anonimizado**")
    st.code(sanitized_text, language="text", line_numbers=True)

    with st.expander("Ver texto extraído antes de anonimizar"):
        st.code(extracted_preview, language="text", line_numbers=True)


def _show_aegisdoc_panel() -> str:
    page_intro(
        "AegisDoc · Anonimización de documentos",
        "Sube PDFs (incluidos escaneados con OCR), documentos DOCX o archivos de texto para anonimizarlos localmente con AegisAgent.",
    )

    doc_col, cfg_col = st.columns([2.2, 1], gap="medium")

    with cfg_col, st.container(key="settings", border=True):
        panel_title("tune", "Configuración")
        profile = st.radio(
            "Perfil de ejecución",
            ("full", "lite"),
            horizontal=True,
            format_func=str.capitalize,
            key="execution_profile",
            width="stretch",
        )
        st.caption("Procesamiento secuencial." if profile == "lite" else "Procesamiento en paralelo.")
        profile_details(profile)

    with doc_col, st.container(key="aegisdoc_panel", border=True):
        panel_title("lock", "Documento a anonimizar")

        upload_gen = st.session_state.get("aegis_upload_gen", 0)
        uploaded_files = st.file_uploader(
            "Sube uno o más documentos (.pdf, .docx, .txt, .log, .json, .yaml, etc. · hasta 15 MiB)",
            type=_AEGISDOC_EXTENSIONS,
            accept_multiple_files=True,
            key=f"aegis_files_{upload_gen}",
        )

        c_opt1, c_opt2 = st.columns(2)
        preserve_ips = c_opt1.checkbox(
            "Conservar IPs internas/privadas",
            value=False,
            key="aegis_preserve_ips",
        )
        force_ocr = c_opt2.checkbox(
            "Forzar OCR en todas las páginas PDF",
            value=False,
            key="aegis_force_ocr",
        )

        c_opt3, c_opt4, c_opt5 = st.columns(3)
        redact_names = c_opt3.checkbox("Anonimizar nombres", value=True, key="aegis_redact_names")
        redact_addresses = c_opt4.checkbox("Anonimizar direcciones", value=True, key="aegis_redact_addresses")
        redact_phones = c_opt5.checkbox("Anonimizar teléfonos", value=True, key="aegis_redact_phones")

        pasted_text = st.text_area(
            "Texto adicional opcional",
            height=140,
            key="aegis_paste_text",
            placeholder="Pega aquí texto adicional si deseas combinarlo o probar sin archivo…",
        )

        with st.container(horizontal=True, key="aegis_actions"):
            run_anon = st.button(
                "Anonimizar documento",
                type="primary",
                icon=":material/verified_user:",
                key="aegis_run_btn",
            )
            st.button(
                "Limpiar",
                on_click=_clear_aegisdoc_state,
                icon=":material/restart_alt:",
                key="aegis_clear_btn",
            )

    if run_anon:
        body_chunks: list[str] = []
        display_chunks: list[str] = []
        labels: list[str] = []
        all_notes: list[str] = []

        if uploaded_files:
            for uf in uploaded_files:
                raw = uf.getvalue()
                if len(raw) > _MAX_DOC_BYTES:
                    st.error(f"El archivo `{uf.name}` supera el límite de 15 MiB.")
                    return profile
                extracted, notes = _extract_uploaded_document(raw, uf.name, force_ocr=force_ocr)
                all_notes.extend(f"{uf.name}: {n}" for n in notes)
                body_chunks.append(extracted)
                display_chunks.append(f"===== ARCHIVO: {uf.name} =====\n{extracted}")
                labels.append(uf.name)

        if pasted_text and pasted_text.strip():
            clean_paste = pasted_text.strip()
            body_chunks.append(clean_paste)
            display_chunks.append(f"===== TEXTO PEGADO =====\n{clean_paste}")
            labels.append("texto_pegado")

        if not body_chunks:
            st.warning("Sube al menos un documento o pega texto para anonimizar.")
        else:
            combined_body = "\n\n".join(body_chunks)
            combined_display = "\n\n".join(display_chunks)
            source_label = ", ".join(labels)
            base_stem = Path(uploaded_files[0].name).stem if len(uploaded_files) == 1 else "documento_anonimizado"
            output_name = f"{base_stem}_sanitizado.txt"

            try:
                with st.spinner("Extrayendo texto y ejecutando AegisAgent…"):
                    active_profile = cast(ProfileType, profile)
                    profile_cfg = load_profile(active_profile)
                    aegis = AegisDoc()
                    try:
                        llm = LLMClient(profile_cfg, aegisdoc=aegis)
                    except ValueError:
                        llm = None
                    runtime = AgentRuntime(
                        profile=profile_cfg,
                        store=ChromaStore(profile=profile_cfg),
                        llm=llm,
                        aegisdoc=aegis,
                    )

                    base_redaction = aegis.sanitize(
                        combined_body,
                        sensitivity="internal",
                        preserve_network_addresses=preserve_ips,
                        redact_names=redact_names,
                        redact_addresses=redact_addresses,
                        redact_phones=redact_phones,
                    )
                    initial_state: SecurityState = {
                        "session_id": "aegisdoc-ui",
                        "profile": active_profile,
                        "target_scope": source_label,
                        "raw_input_summary": source_label,
                        "sanitized_context": base_redaction.sanitized_context,
                        "contains_sensitive_data": base_redaction.contains_sensitive_data,
                        "redaction_log": list(base_redaction.redaction_log),
                        "retrieved_controls": [],
                        "findings": [],
                        "artifacts": {},
                        "errors": [],
                    }
                    agent_state = run_aegis_agent(initial_state, runtime, raw_text=combined_body)

                    # Reaplica los encabezados de archivo sin pasarlos por los regex/LLM de PII.
                    header_prefix = (
                        f"===== ARCHIVO: {uploaded_files[0].name} =====\n"
                        if uploaded_files and len(uploaded_files) == 1
                        else ""
                    )
                    if header_prefix:
                        agent_state = {
                            **agent_state,
                            "sanitized_context": f"{header_prefix}{agent_state.get('sanitized_context', '')}",
                        }

                st.session_state["aegis_last_result"] = (
                    agent_state,
                    base_redaction.sensitivity,
                    source_label,
                    output_name,
                    all_notes,
                    combined_display,
                )
            except Exception as exc:
                st.error(f"No se pudo anonimizar el documento con AegisAgent: {exc}")

    if "aegis_last_result" in st.session_state:
        saved_state, saved_sens, saved_label, saved_out, saved_notes, saved_raw_txt = st.session_state[
            "aegis_last_result"
        ]
        _render_redaction_output(saved_state, saved_sens, saved_label, saved_out, saved_notes, saved_raw_txt)

    return profile


def main() -> None:
    st.set_page_config(page_title="SovereignSec AI", page_icon=":material/shield:", layout="wide")
    masthead()
    aegis_tab, dfir_tab, red_tab, ai_safety_tab, grc_tab = st.tabs(
        (
            ":material/verified_user: AegisDoc",
            ":material/shield: Blue Team",
            ":material/radar: Red Team",
            ":material/psychology: AI Safety",
            ":material/rule: GRC Líder",
        ),
        key="workspace",
    )
    with aegis_tab:
        profile = _show_aegisdoc_panel()
    active_profile = cast(ProfileType, profile)
    for tab, view, args in (
        (dfir_tab, show_dfir_case, (active_profile,)),
        (red_tab, show_red_team, ()),
        (ai_safety_tab, show_ai_safety, (active_profile,)),
        (grc_tab, show_grc, (active_profile,)),
    ):
        with tab:
            try:
                view(*args)
            except SessionStoreError as exc:
                st.error(f"{exc} Revisa el archivo de sesiones de esta pestaña antes de continuar.")


if __name__ == "__main__":
    main()
