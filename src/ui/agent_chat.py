"""Chat por agente y sesión del navegador."""

import streamlit as st

from src.intelligence.llm import ExternalInferenceBlocked, InferenceError
from src.runtime.profile_manager import load_environment
from src.services.agent_chat import ROLES, reply
from src.services.public_llm import MAX_CHARS


def show_chat(agent, profile):
    name, specialty = ROLES[agent]
    key = f"deepseek_{agent}"
    with st.container(border=True):
        title, actions = st.columns([3, 1])
        title.subheader(f"{name} · DeepSeek", anchor=False)
        title.caption(specialty)
        if actions.button("Nuevo chat", key=f"{key}_reset"):
            st.session_state.pop(key, None)
            st.session_state.pop(f"{key}_consent", None)
        history = st.session_state.get(key, [])
        with st.container(height=420):
            if not history:
                st.caption("Conversación nueva.")
            for question, answer in history:
                st.chat_message("user").markdown(question)
                st.chat_message("assistant").markdown(answer)
        consent = st.checkbox(
            "Confirmo autorización de envío a DeepSeek (sin secretos ni credenciales).",
            value=True,
            key=f"{key}_consent",
        )
        question = st.chat_input(
            f"Pregunta a {name} en DeepSeek",
            key=f"{key}_input",
            disabled=not consent,
            max_chars=MAX_CHARS,
        )
        if question and consent:
            try:
                with st.spinner(f"{name} está respondiendo…"):
                    answer = reply(
                        agent,
                        question,
                        history,
                        confirmed=consent,
                        profile=profile,
                        settings=load_environment(),
                    )
            except ExternalInferenceBlocked:
                st.warning("Envío bloqueado por política de privacidad.")
            except InferenceError as error:
                st.error(str(error))
            except ValueError:
                st.error("Revisa el texto y la configuración de DeepSeek en .env.")
            else:
                st.session_state[key] = [*history[-19:], (question, answer)]
                st.rerun()
