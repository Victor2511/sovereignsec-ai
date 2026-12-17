"""Vista del agente GRC líder: consolidación transversal, cumplimiento, reportes y chat."""

from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

import streamlit as st

from src.agents._common import AgentRuntime
from src.agents.grc_agent import run_grc
from src.memory.chroma_store import ChromaStore
from src.privacy.aegisdoc import AegisDoc
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_profile
from src.state.security_state import Finding, ProfileType, SecurityState
from src.ui.design import page_intro, panel_title

_PERSIST_FILE = Path(__file__).resolve().parents[2] / "data" / "grc_sessions.json"


def _normalize_md(text: str) -> str:
    cleaned = re.sub(r"\n{3,}", "\n\n", text)
    return cleaned.strip()


def _build_runtime(profile_name: ProfileType) -> AgentRuntime:
    profile = load_profile(profile_name)
    aegis = AegisDoc()
    try:
        llm = LLMClient(profile, aegisdoc=aegis)
    except ValueError:
        llm = None
    return AgentRuntime(profile=profile, store=ChromaStore(profile=profile), llm=llm, aegisdoc=aegis)


def _collect_findings_from_session() -> list[Finding]:
    """Reúne hallazgos disponibles en sesión desde otras pestañas o ejecuciones previas."""
    collected: list[Finding] = []
    seen_ids: set[str] = set()

    for key in ("ai_safety_last_result", "workflow_last_state", "grc_last_state"):
        st_obj = st.session_state.get(key)
        if isinstance(st_obj, dict):
            for f in st_obj.get("findings", []):
                fid = f.get("id", "")
                if fid and fid not in seen_ids:
                    seen_ids.add(fid)
                    collected.append(f)
    return collected


def _serialize_state(state: SecurityState | None) -> dict[str, Any] | None:
    """Convierte SecurityState a un diccionario JSON-serializable para persistir en disco."""
    if not isinstance(state, dict):
        return None
    return {
        "session_id": state.get("session_id", ""),
        "profile": state.get("profile", "full"),
        "target_scope": state.get("target_scope", ""),
        "raw_input_summary": state.get("raw_input_summary", ""),
        "sanitized_context": state.get("sanitized_context", ""),
        "contains_sensitive_data": bool(state.get("contains_sensitive_data", False)),
        "redaction_log": list(state.get("redaction_log", [])),
        "retrieved_controls": list(state.get("retrieved_controls", [])),
        "findings": list(state.get("findings", [])),
        "artifacts": dict(state.get("artifacts", {})),
        "errors": list(state.get("errors", [])),
    }


def _load_persisted_sessions(aegis: AegisDoc, profile_name: ProfileType) -> tuple[dict[str, dict[str, Any]], str] | None:
    """Carga sesiones GRC guardadas en disco si existen y son válidas."""
    if not _PERSIST_FILE.is_file():
        return None
    try:
        payload = json.loads(_PERSIST_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    raw_sessions = payload.get("sessions")
    if not isinstance(raw_sessions, dict) or not raw_sessions:
        return None

    restored: dict[str, dict[str, Any]] = {}
    for sid, item in raw_sessions.items():
        if not isinstance(sid, str) or not isinstance(item, dict):
            continue
        msgs: list[dict[str, str]] = []
        for m in item.get("messages", []):
            if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
                clean_txt = aegis.sanitize(str(m.get("content", "")), sensitivity="public").sanitized_context
                msgs.append({"role": m["role"], "content": _normalize_md(clean_txt)})
        scope_clean = aegis.sanitize(
            str(item.get("scope") or "Evaluación integral SovereignSec AI"),
            sensitivity="public",
        ).sanitized_context
        last_res = _serialize_state(item.get("last_result"))
        if last_res is not None:
            last_res["profile"] = profile_name
        restored[sid] = {
            "title": str(item.get("title") or f"Sesión GRC {sid}"),
            "scope": scope_clean,
            "messages": msgs,
            "last_result": last_res,
        }

    if not restored:
        return None
    active_id = str(payload.get("active_id") or "")
    if active_id not in restored:
        active_id = next(iter(restored))
    return restored, active_id


def _save_persisted_sessions(sessions: dict[str, dict[str, Any]], active_id: str, aegis: AegisDoc) -> None:
    """Persiste las sesiones GRC en disco saneando textos antes de escribir."""
    try:
        _PERSIST_FILE.parent.mkdir(parents=True, exist_ok=True)
        safe_sessions: dict[str, Any] = {}
        for sid, item in sessions.items():
            safe_msgs = [
                {
                    "role": m["role"],
                    "content": _normalize_md(
                        aegis.sanitize(str(m.get("content", "")), sensitivity="public").sanitized_context
                    ),
                }
                for m in item.get("messages", [])
            ]
            safe_sessions[sid] = {
                "title": str(item.get("title") or f"Sesión GRC {sid}"),
                "scope": aegis.sanitize(str(item.get("scope") or ""), sensitivity="public").sanitized_context,
                "messages": safe_msgs,
                "last_result": _serialize_state(item.get("last_result")),
            }
        _PERSIST_FILE.write_text(
            json.dumps({"active_id": active_id, "sessions": safe_sessions}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


def _ensure_sessions(aegis: AegisDoc, profile_name: ProfileType) -> tuple[dict[str, dict[str, Any]], str]:
    """Inicializa el almacén de sesiones GRC cargando desde disco si hay historial previo."""
    if "grc_sessions" not in st.session_state:
        loaded = _load_persisted_sessions(aegis, profile_name)
        if loaded is not None:
            st.session_state["grc_sessions"], st.session_state["grc_active_session"] = loaded
        else:
            first_id = uuid4().hex[:8]
            st.session_state["grc_sessions"] = {
                first_id: {
                    "title": f"GRC {datetime.now().strftime('%H:%M')}",
                    "scope": "Evaluación integral SovereignSec AI",
                    "messages": [],
                    "last_result": None,
                }
            }
            st.session_state["grc_active_session"] = first_id
            _save_persisted_sessions(
                st.session_state["grc_sessions"],
                st.session_state["grc_active_session"],
                aegis,
            )

    sessions: dict[str, dict[str, Any]] = st.session_state["grc_sessions"]
    active_id: str = st.session_state.get("grc_active_session", "")
    if active_id not in sessions:
        active_id = next(iter(sessions))
        st.session_state["grc_active_session"] = active_id
    return sessions, active_id


def _answer_grc_question(question: str, state: SecurityState, runtime: AgentRuntime) -> str:
    """Responde consultas estratégicas o de cumplimiento usando el contexto saneado de GRC."""
    clean_q = runtime.aegisdoc.sanitize(question, sensitivity="public").sanitized_context
    findings_brief = "\n".join(
        f"- [{f['severity']}] ({f['category']}) {f['title']}: {f['remediation']}"
        for f in state["findings"][:12]
    ) or "- Sin hallazgos registrados aún."
    controls_brief = "\n".join(f"- {c[:240]}" for c in state["retrieved_controls"][:5]) or "- Sin controles recuperados."

    if runtime.llm is None:
        return (
            "Modo local sin LLM activo: revisa los hallazgos consolidados y prioriza primero los ítems de "
            "severidad crítica/alta alineados con ISO 27001, ISO 42001 y NIST CSF 2.0."
        )

    prompt = (
        "Actúa como el agente líder de GRC de SovereignSec AI. Responde de forma clara, accionable y en español "
        "sobre estrategia, cumplimiento normativo y priorización entre áreas (Red Team, Blue Team, Cloud/IaC, AI Safety).\n\n"
        f"Alcance: {state['target_scope']}\n"
        f"Hallazgos consolidados:\n{findings_brief}\n\n"
        f"Controles de referencia:\n{controls_brief}\n\n"
        f"Consulta del usuario: {clean_q}"
    )
    try:
        reply = runtime.llm.generate(prompt, sensitivity="confidential")
        return runtime.aegisdoc.sanitize(reply, sensitivity="confidential").sanitized_context
    except Exception as exc:
        return f"No se pudo completar la respuesta conversacional de GRC: {exc}"


def show_grc(profile_name: ProfileType) -> None:
    """Renderiza el panel del agente GRC líder, sesiones persistentes, reporte consolidado y chat."""
    page_intro(
        "GRC Líder · Gobernanza, Cumplimiento y Reportes",
        "Consolida descubrimientos de todas las áreas, define prioridades y cumplimiento, genera el informe y conversa sobre los hallazgos.",
    )

    aegis_guard = AegisDoc()
    sessions, active_id = _ensure_sessions(aegis_guard, profile_name)
    session = sessions[active_id]

    session_findings = _collect_findings_from_session()
    base_state: SecurityState = session.get("last_result") or {
        "session_id": uuid4().hex,
        "profile": profile_name,
        "target_scope": session["scope"],
        "raw_input_summary": "Consolidación GRC",
        "sanitized_context": "",
        "contains_sensitive_data": bool(session_findings),
        "redaction_log": [],
        "retrieved_controls": [],
        "findings": session_findings,
        "artifacts": {},
        "errors": [],
    }
    if session_findings and not base_state["findings"]:
        base_state = {**base_state, "findings": session_findings}
    st.session_state["grc_last_state"] = base_state

    main_col, side_col = st.columns([2.25, 1], gap="medium")

    with side_col, st.container(key="grc_sessions_panel", border=True):
        panel_title("forum", "Sesiones de GRC")
        session_ids = list(sessions.keys())
        selected_id = st.selectbox(
            "Cambiar de chat",
            options=session_ids,
            index=session_ids.index(active_id),
            format_func=lambda sid: f"{sessions[sid]['title']} ({len(sessions[sid]['messages'])} msg)",
            key="grc_session_selector",
        )
        if selected_id != active_id:
            st.session_state["grc_active_session"] = selected_id
            if sessions[selected_id].get("last_result") is not None:
                st.session_state["grc_last_state"] = sessions[selected_id]["last_result"]
            _save_persisted_sessions(sessions, selected_id, aegis_guard)
            st.rerun()

        c_new, c_del = st.columns(2)
        if c_new.button("Nuevo chat", key="grc_new_chat", width="stretch", icon=":material/add:"):
            new_id = uuid4().hex[:8]
            sessions[new_id] = {
                "title": f"GRC {datetime.now().strftime('%H:%M')} · {len(sessions) + 1}",
                "scope": session["scope"],
                "messages": [],
                "last_result": None,
            }
            st.session_state["grc_active_session"] = new_id
            st.session_state.pop("grc_last_state", None)
            _save_persisted_sessions(sessions, new_id, aegis_guard)
            st.rerun()

        if c_del.button("Borrar chat", key="grc_del_chat", width="stretch", icon=":material/delete:"):
            if len(sessions) > 1:
                sessions.pop(active_id, None)
                next_id = next(iter(sessions))
                st.session_state["grc_active_session"] = next_id
                _save_persisted_sessions(sessions, next_id, aegis_guard)
            else:
                sessions[active_id]["messages"] = []
                sessions[active_id]["last_result"] = None
                st.session_state.pop("grc_last_state", None)
                _save_persisted_sessions(sessions, active_id, aegis_guard)
            st.rerun()

        st.divider()
        st.metric("Hallazgos consolidados", len(base_state["findings"]))
        st.metric("Controles recuperados", len(base_state["retrieved_controls"]))
        st.caption(f"Perfil activo: **{profile_name.upper()}**")

    with main_col:
        with st.container(key="grc_consolidation_panel", border=True):
            panel_title("rule", "Consolidación de hallazgos y estrategia GRC")
            scope = st.text_input(
                "Alcance ejecutivo / normativo",
                value=session["scope"],
                key=f"grc_scope_input_{active_id}",
            )
            if scope != session["scope"]:
                session["scope"] = scope
                _save_persisted_sessions(sessions, active_id, aegis_guard)
            st.caption(f"Hallazgos detectados en sesión para consolidar: **{len(base_state['findings'])}**")
            consolidate_btn = st.button(
                "Consolidar hallazgos y generar reporte GRC",
                type="primary",
                icon=":material/summarize:",
                key=f"grc_consolidate_btn_{active_id}",
            )

        if consolidate_btn:
            try:
                runtime = _build_runtime(profile_name)
                working_state: SecurityState = {
                    **base_state,
                    "profile": profile_name,
                    "target_scope": runtime.aegisdoc.sanitize(scope, sensitivity="public").sanitized_context,
                    "findings": session_findings or base_state["findings"],
                }
                with st.spinner("Consolidando hallazgos, estrategia de cumplimiento y reporte..."):
                    updated = run_grc(working_state, runtime, generate_report=True)
                serialized = _serialize_state(updated)
                session["last_result"] = serialized
                st.session_state["grc_last_state"] = updated
                base_state = updated
                _save_persisted_sessions(sessions, active_id, aegis_guard)
            except Exception as exc:
                st.error(f"Error al consolidar con el agente GRC: {exc}")

        report_md = (base_state.get("artifacts") or {}).get("final_report_md")
        if report_md:
            with st.expander("Ver reporte consolidado (GRC + hallazgos)", expanded=False):
                st.markdown(report_md)
                st.download_button(
                    "Descargar reporte GRC (.md)",
                    data=report_md.encode("utf-8"),
                    file_name=f"reporte_grc_{active_id}.md",
                    mime="text/markdown",
                    key=f"grc_download_report_{active_id}",
                )

        st.divider()
        st.subheader(f"Conversar con el agente GRC líder · {session['title']}", anchor=False)
        st.caption(
            "Pregunta por prioridades, brechas de cumplimiento (ISO 27001 / ISO 42001 / NIST CSF 2.0 / OWASP) o cruces entre áreas."
        )

        for msg in session["messages"]:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        user_prompt = st.chat_input(
            "Consulta al agente GRC sobre los hallazgos, estrategia o cumplimiento...",
            key=f"grc_chat_input_{active_id}",
        )
        if user_prompt:
            session["messages"].append({"role": "user", "content": user_prompt})
            with st.chat_message("user"):
                st.markdown(user_prompt)

            with st.chat_message("assistant"), st.status(
                "Procesando consulta con GRC Líder...", expanded=True
            ) as status:
                try:
                    status.write("Preparando runtime y saneando consulta con AegisDoc...")
                    runtime = _build_runtime(profile_name)

                    status.write("Consultando hallazgos consolidados y marcos normativos...")
                    reply = _answer_grc_question(user_prompt, base_state, runtime)
                    status.update(label="Respuesta GRC lista", state="complete", expanded=False)
                except Exception as exc:
                    reply = f"No se pudo completar la respuesta conversacional de GRC: {exc}"
                    status.update(label="Error al consultar GRC Líder", state="error", expanded=True)

                st.markdown(reply)

            session["messages"].append({"role": "assistant", "content": reply})
            _save_persisted_sessions(sessions, active_id, aegis_guard)
