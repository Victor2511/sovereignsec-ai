"""Revisión defensiva y asistencia táctica sobre evidencias aportadas."""
from hashlib import sha256

import streamlit as st

from src.agents.red_team_agent import analyze_buffers
from src.red_team.advisor import answer_review, build_tactical_plan, discrepancies
from src.red_team.reporting import render_bundle, topic
from src.red_team.scope import ScopePolicy
from src.red_team.tools import FORMATS
from src.ui.design import page_intro, panel_title


def _clear_red_team() -> None:
    st.session_state["red_generation"] = st.session_state.get("red_generation", 0) + 1
    for key in ("red_scope", "red_target", "red_notes", "red_paste", "red_question", "red_signature", "red_review"):
        st.session_state.pop(key, None)


def show_red_team() -> None:
    page_intro("Revisión de hallazgos", "Contrasta las evidencias del activo y revisa las prioridades de la auditoría.")
    with st.container(key="red_panel", border=True):
        panel_title("radar", "Alcance y evidencias")
        left, right = st.columns(2)
        scope = left.text_input("Alcance autorizado", placeholder="192.0.2.0/24, app.example.test", key="red_scope")
        target = right.text_input("Activo del informe", placeholder="192.0.2.10", key="red_target")
        notes = st.text_area(
            "Hallazgos del activo · uno por línea", key="red_notes", max_chars=32000, height=130,
            placeholder="La cuenta administrativa carece de MFA.\nEl certificado TLS está próximo a vencer.",
            help="Hasta 500 caracteres por línea. Omite credenciales y datos personales.",
        )
        with st.expander("Pegar una salida o incorporar exportaciones", icon=":material/attach_file:"):
            fmt = st.selectbox("Formato de los archivos", FORMATS, key="red_format")
            pasted = st.text_area(
                "Salida del formato seleccionado", key="red_paste", max_chars=250000,
                help="Incluye la cabecera del activo en Nmap. Retira secretos antes de pegar.",
            )
            uploads = st.file_uploader(
                "Archivos del mismo formato · hasta 4 MiB cada uno", accept_multiple_files=True,
                key=f"red_files_{st.session_state.get('red_generation', 0)}",
            )
        with st.container(horizontal=True):
            submitted = st.button("Analizar hallazgos", type="primary", key="red_analyze", icon=":material/analytics:")
            st.button("Limpiar", on_click=_clear_red_team, key="red_clear", icon=":material/restart_alt:")

    # Vincular el resultado a sus entradas para no atribuir informes anteriores a otro activo.
    signature = (
        scope,
        target,
        sha256(notes.encode()).digest(),
        fmt,
        sha256(pasted.encode()).digest(),
        tuple(file.file_id for file in uploads),
    )
    if st.session_state.get("red_signature") != signature:
        st.session_state.pop("red_review", None)

    if submitted:
        st.session_state.pop("red_review", None)
        try:
            policy = ScopePolicy(profile="audit", assets=tuple(a.strip() for a in scope.split(",")))
            asset = policy.require(target.strip())
        except ValueError:
            st.error("Revisa el alcance y el activo. Usa IP, CIDR, host o URL autorizados, separados por comas.")
            return
        if not notes.strip() and not uploads and not pasted.strip():
            st.error("Añade hallazgos o una exportación para este activo.")
            return
        if len(uploads) + bool(notes.strip()) + bool(pasted.strip()) > 12 or any(file.size > 4 * 1024**2 for file in uploads):
            st.error("Se admiten hasta 12 entradas de 4 MiB cada una. El texto cuenta como una entrada.")
            return
        inputs = [("findings", asset, notes.encode())] if notes.strip() else []
        if pasted.strip():
            inputs.append((fmt, asset, pasted.encode()))
        inputs.extend((fmt, asset, file.getvalue()) for file in uploads)
        try:
            sources, facts = analyze_buffers(policy, inputs)
            files = render_bundle(policy, sources, facts)
        except (OSError, ValueError, RuntimeError):
            st.error("No se pudo validar el lote. Revisa formato, alcance, longitud de las líneas y datos sensibles.")
            return
        st.session_state["red_signature"] = signature
        st.session_state["red_review"] = (asset, facts, files)

    if "red_review" not in st.session_state:
        return

    asset, facts, files = st.session_state["red_review"]
    st.divider()
    st.subheader("Plan de revisión")
    metrics = st.columns(3)
    metrics[0].metric("Activo", asset)
    metrics[1].metric("Registros consolidados", len(facts))
    metrics[2].metric("Prioridad máxima", f"{max((f.score for f in facts), default=0)}/100")

    if discrepancies(facts):
        st.warning(answer_review(facts, "discrepancias"))

    tactical_items = build_tactical_plan(facts)
    if tactical_items:
        with st.expander("Plan táctico · Comandos sugeridos, hipótesis y marcos", expanded=True):
            for item in tactical_items[:8]:
                st.markdown(f"**{item.service_summary}** (`{item.fact_id}`)")
                for hyp in item.hypotheses:
                    st.write(f"• *Hipótesis:* {hyp}")
                for cmd in item.suggested_commands:
                    st.code(cmd, language="bash")
                if item.kill_chain_phases or item.mitre_techniques:
                    st.caption(
                        f"Kill Chain: {', '.join(item.kill_chain_phases)} · "
                        f"MITRE ATT&CK: {' · '.join(item.mitre_techniques)}"
                    )
                st.caption(item.verification_note)

    question = st.text_input(
        "Consultar la evidencia o pedir sugerencias",
        key="red_question",
        max_chars=512,
        placeholder="¿Qué comandos o sugerencias recomiendas? ¿Qué queda pendiente? ¿Qué CVE se mencionan?",
    )
    if question.strip():
        with st.container(border=True):
            st.text(answer_review(facts, question))

    with st.container(horizontal=True):
        for name, data in files.items():
            mime = "text/markdown" if name.endswith(".md") else "application/json"
            st.download_button(name, data, file_name=name, mime=mime, key="red_" + name, on_click="ignore")

    for i, fact in enumerate(facts[:30]):
        with st.expander(f"{fact.score}/100 · {topic(fact)} · {fact.status}", expanded=i == 0 and not tactical_items):
            st.text(f"{fact.asset} · {fact.excerpt}")
            st.write(fact.remediation)
            for mapping in fact.frameworks:
                st.caption("Contexto de detección · " + mapping)
            if fact.closure:
                st.caption("Evidencia para el cierre")
                st.write(fact.closure)
            st.text("\n".join(fact.references[:5]))
    if len(facts) > 30:
        st.caption("Se muestran los primeros 30 registros. El informe incluye todos los registros y referencias.")
