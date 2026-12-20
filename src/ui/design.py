"""Componentes visuales compartidos. El HTML solo contiene textos de interfaz."""
from base64 import b64encode
from html import escape
from pathlib import Path

import streamlit as st

from src.runtime.profile_manager import load_environment, load_profile
from src.intelligence.llm.provider import deepseek_config
from src.intelligence.llm.routing import mode_for


def _icon(svg: str) -> str:
    data = svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ').replace("currentColor", "#1459d9")
    return '<img alt="" src="data:image/svg+xml;base64,' + b64encode(data.encode()).decode("ascii") + '">'


def masthead() -> None:
    st.html(Path(__file__).with_name("console.css"))
    logo = _icon("""<svg width="36" height="40" viewBox="0 0 36 40" aria-hidden="true">
              <path fill="#1459d9" d="M18 1 34 7v11Q34 31 18 39 2 31 2 18V7Z"/>
              <path fill="#3789ff" d="M18 1 34 7v11Q34 31 18 39Z"/>
              <path d="M25 12 18 9l-8 3v6l15 4v5l-7 4-7-4" stroke="white"
                    stroke-width="3.1" fill="none" stroke-linejoin="round"/>
            </svg>""")
    monitor = _icon("""<svg width="18" height="18" viewBox="0 0 24 24" stroke="currentColor" fill="none"
                 stroke-width="1.8" aria-hidden="true">
              <rect x="3" y="4" width="18" height="13" rx="2"/>
              <path d="M12 17v4M7 21h10"/>
            </svg>""")
    provider = {"local": "Ollama local", "cloud": "DeepSeek", "hybrid": "Híbrido"}[mode_for(load_environment())]
    st.html(f"""
        <div class="ss-top">
          <div class="ss-brand">
            {logo}
            <span>SovereignSec <b>AI</b></span>
          </div>
          <div class="ss-environment">
            {monitor}
            {provider} <span>v2.0</span>
          </div>
        </div>
    """)


def page_intro(title: str, subtitle: str) -> None:
    shield = b64encode(Path(__file__).with_name("shield.svg").read_bytes()).decode("ascii")
    st.html(f'<div class="ss-intro"><h1>{escape(title)}</h1><p>{escape(subtitle)}</p>'
            f'<img alt="" src="data:image/svg+xml;base64,{shield}"></div>')


def panel_title(icon: str, title: str) -> None:
    st.subheader(f":material/{icon}: {title}", anchor=False)


def profile_details(profile: str) -> None:
    settings = load_environment()
    config = load_profile(profile, environ=settings)
    mode = mode_for(settings)
    local = mode != "cloud"
    name = config.default_ollama_model if local else settings.get("EXTERNAL_API_MODEL", "")
    if not local:
        try:
            _, name = deepseek_config(settings)
        except ValueError:
            name = "Revisar configuración de DeepSeek"
    chip = _icon("""<svg width="18" height="18" viewBox="0 0 24 24" stroke="currentColor" fill="none"
                stroke-width="1.7" stroke-linecap="round" aria-hidden="true">
                <rect x="5" y="5" width="14" height="14" rx="3"/><rect x="9" y="9" width="6" height="6" rx="1"/>
                <path d="M9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>
              </svg>""")
    tokens = f"{config.max_context_tokens:,}".replace(",", " ")
    detail = f"Ollama · {tokens} tokens de contexto" if local else "API externa · solo material público"
    if mode == "hybrid":
        detail = "Ollama privado · DeepSeek para notas públicas"
    st.html(f"""
        <div class="ss-model">
          <div>{chip}Modelo configurado</div>
          <strong>{escape(name or 'Sin definir')}</strong>
          <small>{detail}</small>
        </div>
    """)
