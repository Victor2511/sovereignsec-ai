"""Asistente Red Team unificado: historial persistente, alcance, chat con pentest-coder y reporte."""
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import shutil
from uuid import uuid4

import streamlit as st

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    Image = None

try:
    import pytesseract
except ImportError:  # pragma: no cover
    pytesseract = None

from src.agents.red_team_agent import analyze_buffers
from src.red_team.advisor import ask_red_team_copilot
from src.red_team.reporting import render_bundle
from src.red_team.scope import ScopePolicy
from src.red_team.tools import FORMATS
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_environment, load_profile
from src.ui.design import page_intro, panel_title

_CONTEXT_EXTENSIONS = ["png", "jpg", "jpeg", "webp", "nmap", "xml", "json", "txt", "log", "md", "csv"]
_SESSIONS_PATH = Path("data/red_team_sessions.json")
_MAX_STORED_SESSIONS = 30

_NOISE_LINE_RE = re.compile(
    r"^(?:"
    r"[-=*_~`#|>+]{1,12}$"
    r"|```.*$"
    r"|(?:whoami|pwd|id|ls|uname(?:\s+-a)?|cat\s+/etc/os-release|ps\s+aux|ss\s+-tulnp|netstat\s+-tulnp)$"
    r"|(?:\*Adjuntos analizados:\*|Hallazgo/consulta:|->\s*Análisis:)"
    r")",
    re.I,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_session_record(
    title: str = "Sesión inicial Red Team",
    scope: str = "",
    target: str = "",
) -> dict:
    now = _now_iso()
    return {
        "id": uuid4().hex[:10],
        "title": title,
        "scope": scope,
        "target": target,
        "created_at": now,
        "updated_at": now,
        "messages": [],
    }


def _write_sessions_file(sessions: dict[str, dict]) -> None:
    """Crea el directorio y el JSON si no existen y guarda de forma atómica."""
    _SESSIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(
        sessions.items(),
        key=lambda kv: kv[1].get("updated_at", ""),
        reverse=True,
    )[:_MAX_STORED_SESSIONS]
    trimmed = dict(ordered)
    tmp_path = _SESSIONS_PATH.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps({"version": 1, "sessions": trimmed}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    tmp_path.replace(_SESSIONS_PATH)


def _load_or_init_disk_sessions() -> dict[str, dict]:
    """Carga el JSON de sesiones o lo crea inicializado si todavía no existe."""
    if not _SESSIONS_PATH.exists():
        initial = _new_session_record("Sesión inicial Red Team")
        sessions = {initial["id"]: initial}
        _write_sessions_file(sessions)
        return sessions

    try:
        raw = json.loads(_SESSIONS_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("sessions"), dict) and raw["sessions"]:
            return raw["sessions"]
    except Exception:
        pass

    initial = _new_session_record("Sesión inicial Red Team")
    sessions = {initial["id"]: initial}
    _write_sessions_file(sessions)
    return sessions


def _sync_session_to_ui(session: dict) -> None:
    st.session_state["red_scope"] = session.get("scope", "")
    st.session_state["red_target"] = session.get("target", "")
    st.session_state["red_chat_history"] = [
        (m.get("user", ""), m.get("assistant", "")) for m in session.get("messages", [])
    ]
    st.session_state.pop("red_report_bundle", None)


def _ensure_sessions_state() -> tuple[dict[str, dict], str]:
    if "red_sessions" not in st.session_state:
        disk_sessions = _load_or_init_disk_sessions()
        st.session_state["red_sessions"] = disk_sessions
        latest_id = max(disk_sessions.items(), key=lambda kv: kv[1].get("updated_at", ""))[0]
        st.session_state["red_active_session_id"] = latest_id

    sessions: dict[str, dict] = st.session_state["red_sessions"]
    if not sessions:
        sessions = _load_or_init_disk_sessions()
        st.session_state["red_sessions"] = sessions

    active_id = st.session_state.get("red_active_session_id", "")
    if active_id not in sessions:
        active_id = max(sessions.items(), key=lambda kv: kv[1].get("updated_at", ""))[0]
        st.session_state["red_active_session_id"] = active_id

    if not st.session_state.get("red_hydrated", False):
        _sync_session_to_ui(sessions[active_id])
        st.session_state["red_hydrated"] = True

    return sessions, active_id


def _create_new_chat() -> None:
    sessions, _ = _ensure_sessions_state()
    rec = _new_session_record(f"Chat Red Team #{len(sessions) + 1}")
    sessions[rec["id"]] = rec
    st.session_state["red_active_session_id"] = rec["id"]
    st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
    st.session_state["red_hydrated"] = True
    _sync_session_to_ui(rec)
    _write_sessions_file(sessions)


def _delete_active_chat() -> None:
    sessions, active_id = _ensure_sessions_state()
    if len(sessions) <= 1:
        fresh = _new_session_record("Sesión inicial Red Team")
        st.session_state["red_sessions"] = {fresh["id"]: fresh}
        st.session_state["red_active_session_id"] = fresh["id"]
        st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
        _sync_session_to_ui(fresh)
        _write_sessions_file(st.session_state["red_sessions"])
        return

    sessions.pop(active_id, None)
    next_id = max(sessions.items(), key=lambda kv: kv[1].get("updated_at", ""))[0]
    st.session_state["red_active_session_id"] = next_id
    st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
    _sync_session_to_ui(sessions[next_id])
    _write_sessions_file(sessions)


def _persist_session_meta(scope: str, target: str) -> None:
    sessions, active_id = _ensure_sessions_state()
    rec = sessions[active_id]
    new_scope = scope.strip()
    new_target = target.strip()
    if rec.get("scope") != new_scope or rec.get("target") != new_target:
        st.session_state.pop("red_report_bundle", None)
        rec["scope"] = new_scope
        rec["target"] = new_target
        rec["updated_at"] = _now_iso()
        _write_sessions_file(sessions)


def _persist_turn(user_msg: str, bot_msg: str, scope: str, target: str) -> None:
    sessions, active_id = _ensure_sessions_state()
    rec = sessions[active_id]
    msgs = list(rec.get("messages", []))
    msgs.append({"user": user_msg, "assistant": bot_msg})
    rec["messages"] = msgs[-24:]
    rec["scope"] = scope.strip()
    rec["target"] = target.strip()
    rec["updated_at"] = _now_iso()

    if rec.get("title", "").startswith(("Chat Red Team #", "Sesión inicial", "Nueva sesión")):
        clean_q = " ".join(user_msg.splitlines()[0].split())[:42]
        if target.strip():
            rec["title"] = f"{target.strip()} · {clean_q}" if clean_q else target.strip()
        elif clean_q:
            rec["title"] = clean_q

    st.session_state["red_chat_history"] = [(m["user"], m["assistant"]) for m in rec["messages"]][-16:]
    _write_sessions_file(sessions)


def _configure_tesseract() -> str | None:
    """Ubica el binario de Tesseract en Windows o PATH y configura pytesseract."""
    if pytesseract is None:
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
            pytesseract.pytesseract.tesseract_cmd = str(candidate)
            return str(candidate)
    return None


def _extract_image_ocr(raw_bytes: bytes) -> str:
    """Extrae texto de una imagen usando Tesseract si está disponible."""
    if Image is None or pytesseract is None:
        return ""
    if not _configure_tesseract():
        return ""

    try:
        img = Image.open(io.BytesIO(raw_bytes))
    except Exception:
        return ""

    for lang in ("spa+eng", "eng", None):
        try:
            text = (
                pytesseract.image_to_string(img, lang=lang).strip()
                if lang
                else pytesseract.image_to_string(img).strip()
            )
            if text:
                return text
        except Exception:
            continue
    return ""


def _summarize_nmap_text(raw_text: str, max_chars: int = 7500) -> str:
    """Condensa salidas largas de Nmap preservando host, puertos abiertos, versiones y scripts."""
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    open_ports = [ln for ln in lines if re.match(r"^\d+/(tcp|udp|sctp)\s+open\b", ln, re.I)]
    script_lines = [ln for ln in lines if ln.startswith(("|", "|_"))]
    header_lines = [
        ln for ln in lines[:12]
        if ln.startswith(("Starting Nmap", "Nmap scan report", "Host is up", "Not shown:"))
    ]
    compact = "\n".join(
        [
            "=== RESUMEN DE ESCANEO NMAP ===",
            *header_lines,
            *open_ports[:65],
            "--- Scripts / Banners relevantes ---",
            *script_lines[:85],
        ]
    )
    if len(compact) <= max_chars:
        return compact
    return compact[:max_chars] + "\n...[salida condensada para evitar saturar el contexto]..."


def _condense_chat_prompt(prompt: str) -> str:
    """Si el mensaje incluye una salida extensa de Nmap o nxc, la resume antes de enviarla al LLM."""
    open_matches = len(re.findall(r"^\d+/(?:tcp|udp|sctp)\s+open\b", prompt, re.M | re.I))
    if len(prompt) > 4500 or ("Nmap scan report for " in prompt and open_matches >= 3):
        return _summarize_nmap_text(prompt)
    return prompt


def _summarize_context_file(uploaded_file) -> str:
    raw = uploaded_file.getvalue()
    name = uploaded_file.name
    lower = name.lower()
    digest_short = sha256(raw).hexdigest()[:16]

    if (uploaded_file.type and uploaded_file.type.startswith("image/")) or lower.endswith(
        (".png", ".jpg", ".jpeg", ".webp")
    ):
        ocr_text = _extract_image_ocr(raw)
        if ocr_text:
            clean_ocr = re.sub(r"\n{3,}", "\n\n", ocr_text)[:5000]
            if "Nmap scan report for " in clean_ocr or re.search(r"^\d+/(?:tcp|udp)\s+open\b", clean_ocr, re.M):
                clean_ocr = _summarize_nmap_text(clean_ocr, max_chars=5000)
            return f"[Captura {name} · sha256:{digest_short} · OCR]:\n{clean_ocr}"
        return (
            f"[Captura {name} · {len(raw)} bytes · sha256:{digest_short}]: "
            "Captura adjunta sin texto OCR detectado; revisa la ruta de Tesseract o pega/adjunta el texto/JSON."
        )

    text = raw.decode("utf-8", errors="replace")
    if lower.endswith(".nmap") or lower.endswith(".xml") or "Nmap scan report for " in text or "<nmaprun" in text:
        return f"[Archivo Nmap {name} · sha256:{digest_short}]:\n{_summarize_nmap_text(text)}"

    if lower.endswith(".json"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                keys = list(parsed.keys())[:15]
                counts = {
                    k: len(v)
                    for k, v in parsed.items()
                    if isinstance(v, (list, dict))
                }
                preview = json.dumps(parsed, ensure_ascii=False)[:3500]
                return (
                    f"[Archivo JSON {name} · sha256:{digest_short}]: claves={keys}, tamaños={counts}\n"
                    f"Extracto:\n{preview}"
                )
        except json.JSONDecodeError:
            pass

    return f"[Archivo {name} · sha256:{digest_short}]:\n{text[:6000]}"


def _extract_clean_findings_from_history(history: list[tuple[str, str]], max_items: int = 24) -> str:
    """Extrae líneas técnicas sustantivas del historial del chat evitando ruido Markdown o comandos sueltos."""
    cleaned_items: list[str] = []
    seen: set[str] = set()

    for user_msg, bot_msg in history[-8:]:
        if bot_msg.startswith("No se pudo consultar el modelo local"):
            continue

        user_first = user_msg.splitlines()[0].strip() if user_msg.strip() else ""
        if user_first and len(user_first) > 8 and not _NOISE_LINE_RE.match(user_first):
            norm_u = re.sub(r"\s+", " ", user_first).strip()
            if norm_u.casefold() not in seen:
                seen.add(norm_u.casefold())
                cleaned_items.append(f"Contexto de sesión: {norm_u[:240]}")

        for raw_line in bot_msg.splitlines():
            line = raw_line.strip()
            line = line.replace("&gt;", ">").replace("&lt;", "<").replace("&quot;", '"')
            line = re.sub(r"^#{1,6}\s*", "", line)
            line = re.sub(r"^[•*-]\s+", "", line)
            line = line.replace("**", "").replace("`", "").strip()

            if not line or len(line) < 12 or len(line) > 320:
                continue
            if _NOISE_LINE_RE.match(line):
                continue
            if line.startswith(("¿Deseas que", "¿Quieres que", "Nota:", "Ejemplo:")):
                continue

            norm_key = re.sub(r"\W+", "", line.casefold())[:90]
            if not norm_key or norm_key in seen:
                continue
            seen.add(norm_key)
            cleaned_items.append(line)

            if len(cleaned_items) >= max_items:
                break
        if len(cleaned_items) >= max_items:
            break

    return "\n".join(cleaned_items)


def _build_report_bundle(scope_raw: str, target_raw: str, notes: str, pasted: str, fmt: str):
    """Genera el paquete de reporte de hallazgos de forma similar al flujo defensivo."""
    clean_scope = scope_raw.strip() or target_raw.strip() or "192.0.2.0/24"
    assets = tuple(a.strip() for a in clean_scope.split(",") if a.strip()) or ("192.0.2.0/24",)
    policy = ScopePolicy(profile="audit", assets=assets)
    candidate_target = target_raw.strip() or assets[0]
    asset = policy.require(candidate_target)

    history: list[tuple[str, str]] = st.session_state.get("red_chat_history", [])
    compiled_notes = notes.strip() or _extract_clean_findings_from_history(history)

    inputs = [("findings", asset, compiled_notes.encode())] if compiled_notes else []
    if pasted.strip():
        inputs.append((fmt, asset, pasted.encode()))
    if not inputs:
        raise ValueError("Añade notas de hallazgos, una salida o conversa primero en el chat.")

    sources, facts = analyze_buffers(policy, inputs)
    return asset, facts, render_bundle(policy, sources, facts)


def _render_scroll_to_bottom() -> None:
    st.markdown('<div id="red-chat-bottom"></div>', unsafe_allow_html=True)
    st.components.v1.html(
        """
        <script>
        setTimeout(() => {
            const doc = window.parent.document;
            const target = doc.getElementById("red-chat-bottom");
            if (target) {
                target.scrollIntoView({ behavior: "smooth", block: "end" });
            }
        }, 120);
        </script>
        """,
        height=0,
    )


def show_red_team() -> None:
    sessions, active_id = _ensure_sessions_state()

    page_intro(
        "Copiloto Red Team (`pentest-coder`)",
        "Gestiona tus chats persistentes, indica el alcance, adjunta salidas o capturas y genera tu reporte.",
    )

    with st.container(key="red_context_bar", border=True):
        panel_title("radar", "Historial de chats, alcance y reporte")

        ordered_ids = [
            sid for sid, _ in sorted(
                sessions.items(),
                key=lambda kv: kv[1].get("updated_at", ""),
                reverse=True,
            )
        ]

        h_col1, h_col2, h_col3 = st.columns([3, 1, 1])
        selected_id = h_col1.selectbox(
            "Conversaciones guardadas",
            options=ordered_ids,
            index=ordered_ids.index(active_id) if active_id in ordered_ids else 0,
            format_func=lambda sid: (
                f"{sessions[sid].get('title', 'Chat')} "
                f"({len(sessions[sid].get('messages', []))} turnos)"
            ),
            key="red_session_selector",
        )
        if selected_id != active_id:
            st.session_state["red_active_session_id"] = selected_id
            st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
            _sync_session_to_ui(sessions[selected_id])
            st.rerun()

        with h_col2:
            st.write("")
            st.button("Nuevo chat", on_click=_create_new_chat, key="red_new_chat", icon=":material/add:")

        with h_col3:
            st.write("")
            st.button("Borrar chat", on_click=_delete_active_chat, key="red_del_chat", icon=":material/delete:")

        c1, c2 = st.columns([2, 2])
        scope = c1.text_input(
            "Alcance autorizado",
            placeholder="192.168.1.0/24, 192.168.1.38",
            key="red_scope",
        )
        target = c2.text_input(
            "Activo objetivo",
            placeholder="192.168.1.38",
            key="red_target",
        )
        _persist_session_meta(scope, target)

        with st.expander("Generar reporte de hallazgos (Markdown / JSON)", expanded=False, icon=":material/description:"):
            r_notes = st.text_area(
                "Hallazgos o notas para el reporte (si lo dejas vacío, toma un resumen del chat)",
                key="red_report_notes",
                height=95,
                placeholder="Hallazgos, servicios expuestos, accesos obtenidos y mitigaciones.",
            )
            r_cols = st.columns([1, 2])
            r_fmt = r_cols[0].selectbox("Formato de salida pegada", FORMATS, key="red_report_fmt")
            r_paste = r_cols[1].text_area(
                "Salida adicional opcional (Nmap, nxc, logs)",
                key="red_report_paste",
                height=75,
            )
            if st.button("Generar reporte", type="primary", key="red_build_report", icon=":material/summarize:"):
                st.session_state.pop("red_report_bundle", None)
                try:
                    with st.spinner("Consolidando hallazgos y generando reporte..."):
                        r_asset, r_facts, r_files = _build_report_bundle(scope, target, r_notes, r_paste, r_fmt)
                    st.session_state["red_report_bundle"] = (r_asset, r_facts, r_files)
                except Exception as exc:
                    st.error(f"No se pudo generar el reporte: {exc}")

            report_data = st.session_state.get("red_report_bundle")
            if report_data:
                r_asset, r_facts, r_files = report_data
                st.success(f"Reporte listo para `{r_asset}` ({len(r_facts)} registros consolidados).")
                with st.container(horizontal=True):
                    for fname, fdata in r_files.items():
                        mime = "text/markdown" if fname.endswith(".md") else "application/json"
                        st.download_button(fname, fdata, file_name=fname, mime=mime, key=f"red_dl_{fname}")

    st.divider()

    chat_box = st.container()
    history: list[tuple[str, str]] = st.session_state.get("red_chat_history", [])
    with chat_box:
        for user_msg, bot_msg in history:
            with st.chat_message("user"):
                st.markdown(user_msg)
            with st.chat_message("assistant"):
                st.markdown(bot_msg)

    with st.container(key="red_composer_footer", border=True):
        uploader_key = f"red_context_files_{st.session_state.get('red_generation', 0)}"
        context_files = st.file_uploader(
            "Adjuntar captura / archivo para el próximo mensaje (.png, .jpg, .nmap, .xml, BloodHound .json, .txt, .log, .md, .csv)",
            type=_CONTEXT_EXTENSIONS,
            accept_multiple_files=True,
            key=uploader_key,
        )

    prompt = st.chat_input(
        "Indica alcance, pega salida de nmap/nxc o pregunta por rutas de ataque, shells y mitigación..."
    )

    if prompt:
        effective_scope = scope.strip()
        effective_target = target.strip()
        scope_prefix = ""
        if effective_scope or effective_target:
            scope_prefix = (
                f"[Contexto definido — Alcance: {effective_scope or 'no indicado'} | "
                f"Activo: {effective_target or 'no indicado'}]\n"
            )

        attached_names = [f.name for f in context_files] if context_files else []
        display_prompt = (
            prompt if len(prompt) <= 4000
            else f"{prompt[:1500]}\n\n...[salida extensa condensada para el análisis]..."
        )
        if attached_names:
            display_prompt += f"\n\n*Adjuntos analizados:* `{', '.join(attached_names)}`"

        with chat_box:
            with st.chat_message("user"):
                st.markdown(display_prompt)

            with st.chat_message("assistant"):
                with st.status("Copiloto Red Team (`pentest-coder`) trabajando...", expanded=True) as status:
                    st.write("Extrayendo contexto de archivos/capturas y preparando el prompt...")
                    attachment_summary = (
                        "\n\n".join(_summarize_context_file(f) for f in context_files)
                        if context_files else ""
                    )
                    current_asset = effective_target or effective_scope
                    settings = load_environment()
                    st.write("Consultando modelo local en Ollama...")
                    try:
                        llm = LLMClient(load_profile("full", environ=settings), environ=settings, timeout=180.0)
                        reply = ask_red_team_copilot(
                            llm,
                            scope_prefix + _condense_chat_prompt(prompt),
                            asset=current_asset,
                            facts=[],
                            attachment_summary=attachment_summary,
                            history=history,
                        )
                        status.update(label="Análisis completado", state="complete", expanded=False)
                    except Exception as exc:
                        reply = f"No se pudo consultar el modelo local (`pentest-coder`): {exc}"
                        status.update(label="Error durante el procesamiento", state="error", expanded=False)
                st.markdown(reply)

        _persist_turn(display_prompt, reply, effective_scope, effective_target)
        if context_files:
            st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
        st.session_state["red_scroll_to_bottom"] = True
        st.rerun()

    if st.session_state.pop("red_scroll_to_bottom", False):
        _render_scroll_to_bottom()