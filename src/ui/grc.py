"""Vista del agente GRC líder: consolidación transversal, cumplimiento, reportes y chat."""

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
    """Renderiza el panel del agente GRC líder, reporte consolidado y chat sobre hallazgos."""
    page_intro(
        "GRC Líder · Gobernanza, Cumplimiento y Reportes",
        "Consolida descubrimientos de todas las áreas, define prioridades y cumplimiento, genera el informe y conversa sobre los hallazgos.",
    )

    session_findings = _collect_findings_from_session()
    base_state: SecurityState = st.session_state.get("grc_last_state") or {
        "session_id": uuid4().hex,
        "profile": profile_name,
        "target_scope": "Evaluación integral SovereignSec AI",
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
        base_state["findings"] = session_findings

    top_left, top_right = st.columns([2, 1], gap="medium")
    with top_left, st.container(key="grc_consolidation_panel", border=True):
        panel_title("rule", "Consolidación de hallazgos y estrategia GRC")
        scope = st.text_input("Alcance ejecutivo / normativo", value=base_state["target_scope"], key="grc_scope_input")
        st.caption(f"Hallazgos detectados en sesión para consolidar: **{len(base_state['findings'])}**")
        consolidate_btn = st.button(
            "Consolidar hallazgos y generar reporte GRC",
            type="primary",
            icon=":material/summarize:",
            key="grc_consolidate_btn",
        )

    with top_right, st.container(key="grc_summary_metrics", border=True):
        panel_title("analytics", "Estado GRC")
        st.metric("Hallazgos consolidados", len(base_state["findings"]))
        st.metric("Controles recuperados", len(base_state["retrieved_controls"]))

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
            st.session_state["grc_last_state"] = updated
            base_state = updated
        except Exception as exc:
            st.error(f"Error al consolidar con el agente GRC: {exc}")

    report_md = base_state["artifacts"].get("final_report_md")
    if report_md:
        with st.expander("Ver reporte consolidado (GRC + hallazgos)", expanded=False):
            st.markdown(report_md)
            st.download_button(
                "Descargar reporte GRC (.md)",
                data=report_md.encode("utf-8"),
                file_name="reporte_grc_sovereignsec.md",
                mime="text/markdown",
                key="grc_download_report",
            )

    st.divider()
    st.subheader("Conversar con el agente GRC líder", anchor=False)
    st.caption("Pregunta por prioridades, brechas de cumplimiento (ISO 27001 / ISO 42001 / NIST CSF 2.0 / OWASP) o cruces entre áreas.")

    if "grc_chat_messages" not in st.session_state:
        st.session_state["grc_chat_messages"] = []

    for msg in st.session_state["grc_chat_messages"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    user_prompt = st.chat_input("Consulta al agente GRC sobre los hallazgos, estrategia o cumplimiento...")
    if user_prompt:
        st.session_state["grc_chat_messages"].append({"role": "user", "content": user_prompt})
        with st.chat_message("user"):
            st.markdown(user_prompt)

        runtime = _build_runtime(profile_name)
        reply = _answer_grc_question(user_prompt, base_state, runtime)
        st.session_state["grc_chat_messages"].append({"role": "assistant", "content": reply})
        with st.chat_message("assistant"):
            st.markdown(reply)
