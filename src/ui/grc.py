"""Vista del agente GRC líder: consolidación transversal, cumplimiento, reportes y chat."""

from datetime import datetime
import os
from typing import Any
from uuid import uuid4

import streamlit as st

from src.agents.grc_agent import run_grc
from src.intelligence.llm import ExternalInferenceBlocked, LLMClient
from src.intelligence.llm.routing import mode_for
from src.memory.session_store import SessionRows
from src.privacy.aegisdoc import AegisDoc
from src.runtime.dependencies import AgentRuntime, create_runtime
from src.runtime.profile_manager import load_environment, load_profile
from src.services.session_service import SessionService, serialize_state as _serialize_state
from src.state.security_state import Finding, ProfileType, SecurityState, merge_findings
from src.ui.design import page_intro, panel_title
from src.ui.inference import document_workflow
from src.ui.skill_results import show_imported_results, show_local_results


def _build_runtime(profile_name: ProfileType) -> AgentRuntime:
    return create_runtime(load_profile(profile_name))


def _resolve_grc_llm(runtime: AgentRuntime) -> tuple[Any | None, str]:
    settings = load_environment()
    current_mode = str(
        st.session_state.get("inference_mode")
        or mode_for(settings)
        or os.environ.get("INFERENCE_MODE")
        or "local"
    ).lower()
    provider_env = str(settings.get("LLM_PROVIDER") or os.environ.get("LLM_PROVIDER") or "ollama").lower()

    if current_mode in ("cloud", "hybrid") or provider_env == "deepseek":
        env_deepseek = {
            **settings,
            "LLM_PROVIDER": "deepseek",
            "ALLOW_EXTERNAL_API": "true",
        }
        try:
            return LLMClient(runtime.profile, aegisdoc=runtime.aegisdoc, environ=env_deepseek), "deepseek"
        except Exception:
            return runtime.llm, "fallback"

    if runtime.llm is not None:
        provider = str(getattr(runtime.llm, "_provider", "") or "ollama").lower()
        return runtime.llm, provider
    return None, "none"


def _collect_findings_from_session() -> list[Finding]:
    """Reúne hallazgos disponibles en sesión desde otras pestañas o ejecuciones previas."""
    collected: list[Finding] = []
    for key in ("ai_safety_last_result", "workflow_last_state", "grc_last_state"):
        st_obj = st.session_state.get(key)
        if isinstance(st_obj, dict):
            collected = merge_findings(collected, st_obj.get("findings", []))
    return collected


def _ensure_sessions(aegis: AegisDoc) -> tuple[dict[str, dict[str, Any]], str]:
    """Inicializa el almacén de sesiones GRC cargando desde disco si hay historial previo."""
    if "grc_sessions" not in st.session_state:
        loaded = SessionService("grc").load_conversations(aegis)
        if loaded is not None:
            st.session_state["grc_sessions"], st.session_state["grc_active_session"] = loaded
        else:
            first_id = uuid4().hex[:8]
            st.session_state["grc_sessions"] = SessionRows({})
            st.session_state["grc_sessions"].update({
                first_id: {
                    "title": f"GRC {datetime.now().strftime('%H:%M')}",
                    "scope": "Evaluación integral SovereignSec AI",
                    "messages": [],
                    "last_result": None,
                }
            })
            st.session_state["grc_active_session"] = first_id
            SessionService("grc").save_conversations(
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

    llm_client, provider = _resolve_grc_llm(runtime)
    if llm_client is None:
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
        sensitivity = "public" if provider == "deepseek" else "confidential"
        reply = llm_client.generate(prompt, sensitivity=sensitivity)
        return runtime.aegisdoc.sanitize(reply, sensitivity=sensitivity).sanitized_context
    except ExternalInferenceBlocked as exc:
        return f"Consulta GRC bloqueada por política de privacidad: {exc}"
    except Exception as exc:
        return f"No se pudo completar la respuesta conversacional de GRC: {exc}"


def show_grc(profile_name: ProfileType) -> None:
    """Renderiza el panel del agente GRC líder, sesiones persistentes, reporte consolidado y chat."""
    page_intro(
        "GRC Líder · Gobernanza, Cumplimiento y Reportes",
        "Consolida descubrimientos de todas las áreas, define prioridades y cumplimiento, genera el informe y conversa sobre los hallazgos.",
    )

    document_workflow(profile_name)
    aegis_guard = AegisDoc()
    sessions, active_id = _ensure_sessions(aegis_guard)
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
    st.session_state["grc_last_state"] = _serialize_state(base_state)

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
            SessionService("grc").save_conversations(sessions, selected_id, aegis_guard)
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
            SessionService("grc").save_conversations(sessions, new_id, aegis_guard)
            st.rerun()

        if c_del.button("Borrar chat", key="grc_del_chat", width="stretch", icon=":material/delete:"):
            if len(sessions) > 1:
                sessions.pop(active_id, None)
                next_id = next(iter(sessions))
                st.session_state["grc_active_session"] = next_id
                SessionService("grc").save_conversations(sessions, next_id, aegis_guard)
            else:
                sessions[active_id]["messages"] = []
                sessions[active_id]["last_result"] = None
                st.session_state.pop("grc_last_state", None)
                SessionService("grc").save_conversations(sessions, active_id, aegis_guard)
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
                SessionService("grc").save_conversations(sessions, active_id, aegis_guard)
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
                st.session_state["grc_last_state"] = serialized
                base_state = updated
                SessionService("grc").save_conversations(sessions, active_id, aegis_guard)
            except Exception as exc:
                st.error(f"Error al consolidar con el agente GRC: {exc}")

        if session.get("last_result"):
            show_local_results(base_state, "grc")
        workflow = st.session_state.get("workflow_last_state")
        if isinstance(workflow, dict) and workflow.get("artifacts"):
            show_local_results(workflow, None)
        show_imported_results()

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
            SessionService("grc").save_conversations(sessions, active_id, aegis_guard)
