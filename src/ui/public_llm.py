"""Interfaz de una sola consulta con selección explícita de proveedor."""

import streamlit as st

from src.intelligence.llm import ExternalInferenceBlocked, InferenceError
from src.runtime.profile_manager import load_environment
from src.services.public_llm import MAX_CHARS, PROVIDERS, ask_public, public_client


def show_public_llm(profile):
    st.subheader("Consulta pública")
    st.caption("Solo se procesa el texto de esta consulta. Los expedientes, archivos e historiales quedan fuera.")
    settings = load_environment()
    if settings.get("LLM_PROVIDER") == "deepseek":
        st.info("Con DeepSeek como proveedor global, los agentes conservan sus reglas locales. "
                "Para usar Ollama en los agentes configura LLM_PROVIDER=ollama.")
    provider = st.radio("Proveedor para esta consulta", PROVIDERS, horizontal=True,
                        format_func=lambda p: "Ollama · local" if p == "ollama" else "DeepSeek · nube",
                        index=int(settings.get("LLM_PROVIDER") == "deepseek"), key="public_provider")
    try:
        _, model, _ = public_client(provider, profile=profile, environ=settings)
    except ExternalInferenceBlocked as exc:
        st.warning(str(exc))
        return
    except ValueError:
        st.warning("Revisa en .env la clave, el modelo y el destino del proveedor seleccionado.")
        return
    st.caption(f"Modelo seleccionado · {model}")
    cloud = provider == "deepseek"
    if cloud:
        st.warning("DeepSeek recibirá tu consulta por Internet y puede cobrar por el uso. "
                   "Evita datos personales, credenciales y material interno.")
    with st.form(f"public_form_{provider}", clear_on_submit=True, enter_to_submit=False):
        text = st.text_area("Pregunta o texto público", max_chars=MAX_CHARS, key=f"public_input_{provider}",
                            placeholder="Resume los principios de una política de conservación documental.")
        confirmed = cloud and st.checkbox("Confirmo que el texto es público y autorizo este envío a DeepSeek.",
                                          key="public_consent")
        submit = st.form_submit_button("Enviar a DeepSeek" if cloud else "Consultar Ollama")
    if submit:
        try:
            with st.spinner("Procesando la consulta…"):
                response = ask_public(provider, text, profile=profile, confirmed=confirmed, environ=settings)
        except (ExternalInferenceBlocked, InferenceError, ValueError) as exc:
            st.error(str(exc))
        else:
            st.text(response)
