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
        title, actions = st.columns([3, 1], vertical_alignment="center")
        with title:
            st.subheader(f"{name} · DeepSeek", anchor=False)
            st.caption(specialty)
        with actions:
            if st.button("Nuevo chat", key=f"{key}_reset", width="stretch"):
                st.session_state.pop(key, None)
                st.session_state.pop(f"{key}_consent", None)
                st.rerun()

        history = st.session_state.get(key, [])
        container_height = 420 if history else 240
        with st.container(height=container_height):
            if not history:
                st.caption("Conversación nueva.")
            for question, answer in history:
                st.chat_message("user").markdown(question)
                st.chat_message("assistant").markdown(answer)

        consent = st.checkbox(
            "Confirmo autorización de envío a DeepSeek (sin secretos ni credenciales).",
            value=st.session_state.get(f"{key}_consent", True),
            key=f"{key}_consent",
        )
        question = st.chat_input(
            f"Pregunta a {name} en DeepSeek",
            key=f"{key}_input",
            disabled=not consent,
            max_chars=MAX_CHARS,
        )
        if question and consent:
            settings = {**load_environment(), "ALLOW_EXTERNAL_API": "true"}
            try:
                with st.spinner(f"{name} está respondiendo…"):
                    answer = reply(
                        agent,
                        question,
                        history,
                        confirmed=consent,
                        profile=profile,
                        settings=settings,
                    )
            except ExternalInferenceBlocked as error:
                st.warning(f"Envío bloqueado por política de privacidad: {error}")
            except InferenceError as error:
                st.error(str(error))
            except ValueError as error:
                st.error(f"Revisa el texto y la configuración de DeepSeek en .env: {error}")
            else:
                st.session_state[key] = [*history[-19:], (question, answer)]
                st.rerun()
