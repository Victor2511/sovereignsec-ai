"""Selección por sesión y revisión documental del grafo desde GRC."""

import streamlit as st

from src.graph.workflow import Evidence, run_workflow
from src.intelligence.llm import ExternalInferenceBlocked
from src.intelligence.llm.routing import MODES, TASKS, mode_for
from src.runtime.profile_manager import load_environment
from src.services.public_llm import MAX_CHARS, public_client

LABELS = {"local": "Ollama local", "hybrid": "Híbrido", "cloud": "DeepSeek"}


def global_selector():
    settings = load_environment()
    try:
        default = mode_for(settings)
    except ValueError as error:
        st.warning(str(error))
        default = "local"
    mode = st.selectbox("Inferencia de los agentes", MODES, index=MODES.index(default),
                        format_func=LABELS.get, key="inference_mode")
    if mode != "local":
        try:
            _, model, _ = public_client("deepseek", environ=settings)
        except (ValueError, ExternalInferenceBlocked):
            st.warning("DeepSeek no está preparado. Revisa ALLOW_EXTERNAL_API, DEEPSEEK_API_KEY y DEEPSEEK_MODEL.")
        else:
            private = "Ollama" if mode == "hybrid" else "reglas locales sin LLM"
            st.caption(f"{model} · Chats públicos por agente y análisis conjunto en GRC Líder. Datos privados · {private}.")
    return mode


def document_workflow(profile):
    mode = mode_for(load_environment())
    with st.expander("Análisis documental con los siete agentes"):
        st.caption("Se ejecuta el grafo completo sobre estas notas, sin incorporar sesiones ni adjuntos.")
        with st.form(f"document_{mode}", clear_on_submit=True, enter_to_submit=False):
            text = st.text_area("Notas para los agentes", max_chars=MAX_CHARS, key=f"notes_{mode}")
            approved = False
            if mode != "local":
                approved = st.checkbox(
                    "Confirmo que estas notas son públicas y autorizo hasta 7 solicitudes facturables a DeepSeek.",
                    key=f"approve_{mode}")
                if mode == "hybrid":
                    st.caption("Sin autorización, se usa Ollama local.")
            submit = st.form_submit_button("Ejecutar los siete agentes")
        if not submit:
            return
        if not text.strip() or (mode == "cloud" and not approved):
            st.warning("Escribe las notas y confirma el envío si has elegido DeepSeek.")
            return
        try:
            with st.spinner("Analizando el documento…"):
                state = run_workflow("Revisión documental", Evidence(text), profile=profile,
                                     public_notes=approved, document_analysis=True)
        except (ExternalInferenceBlocked, ValueError):
            st.error("No se pudo iniciar el análisis. Revisa el modo, el modelo y la autorización.")
            return
        if approved and state["contains_sensitive_data"]:
            st.warning("AegisDoc detectó contenido sensible. Se bloqueó el envío externo.")
        if state["errors"]:
            st.warning("Hay análisis incompletos. Se mantienen los resultados locales disponibles.")
        artifacts = state["artifacts"]
        for agent in TASKS:
            st.write(f"**{agent}** · {artifacts.get(agent + '_provider', 'sin inferencia')}")
            st.text(artifacts.get(agent + "_analysis", "Sin respuesta del modelo."))
        st.download_button("Descargar informe de los agentes", artifacts["final_report_md"],
                           file_name="informe-documental.md", mime="text/markdown", on_click="ignore")
