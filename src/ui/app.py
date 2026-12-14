"""Consola local de auditorías y resultados en Streamlit."""

import sys
from pathlib import Path

import streamlit as st

if not __package__:
    # El lanzador de Streamlit agrega el directorio del script, no la raíz del proyecto.
    project_root = str(Path(__file__).resolve().parents[2])
    if project_root not in sys.path:
        sys.path.insert(0, project_root)

from src.graph.scenarios import SCENARIOS
from src.graph.workflow import EVIDENCE_LABELS, Evidence, run_workflow
from src.state.security_state import SecurityState
from src.tools.pcap_ingestor import ForensicInputError, LOG_SUFFIXES, MAX_EVIDENCE_BYTES, read_network_evidence
from src.ui.dfir import show_dfir_case
from src.ui.design import masthead, page_intro, panel_title, profile_details
from src.ui.red_team import show_red_team

_SEVERITY = {
    "critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa",
}
_CATEGORY = {
    "red_team": "Superficie HTTP", "blue_team": "SOC", "cloud_sec": "Infraestructura",
    "ai_safety": "Seguridad de IA", "grc": "Gobernanza y cumplimiento", "privacy": "Privacidad",
}


def _load_scenario() -> None:
    st.session_state["audit_generation"] = st.session_state.get("audit_generation", 0) + 1
    st.session_state.pop("last_result", None)
    scenario = SCENARIOS[st.session_state["scenario"]]
    st.session_state["scope"] = scenario.target_scope
    st.session_state["context"] = scenario.evidence.text
    st.session_state["kind"] = scenario.evidence.kind
    st.session_state["filename"] = scenario.evidence.filename


def _clear_audit_inputs() -> None:
    st.session_state["audit_generation"] = st.session_state.get("audit_generation", 0) + 1
    st.session_state["scope"] = ""
    st.session_state["context"] = ""
    st.session_state["filename"] = ""
    st.session_state.pop("last_result", None)


def _show_findings(state: SecurityState) -> None:
    left, right = st.columns(2)
    severity = left.multiselect("Severidad", _SEVERITY, format_func=_SEVERITY.__getitem__, key="severity_filter")
    category = right.multiselect("Categoría", _CATEGORY, format_func=_CATEGORY.__getitem__, key="category_filter")
    findings = [
        item for item in state["findings"]
        if (not severity or item["severity"] in severity) and (not category or item["category"] in category)
    ]
    if not findings:
        message = "Ningún hallazgo coincide con los filtros." if state["findings"] else "Sin hallazgos en esta corrida."
        st.info(message)
        return
    st.dataframe(
        [
            {
                "Hallazgo": item["title"],
                "Severidad": _SEVERITY[item["severity"]],
                "Categoría": _CATEGORY[item["category"]],
            }
            for item in findings
        ],
        hide_index=True,
    )
    for item in findings:
        with st.expander(item["title"]):
            st.text(item["description"])
            st.caption("Evidencia saneada")
            st.text(item["evidence_sanitized"])
            st.caption("Remediación")
            st.text(item["remediation"])
            st.caption(", ".join(item["frameworks"]))


def _show_artifacts(state: SecurityState) -> None:
    artifacts = state["artifacts"]
    report = artifacts["final_report_md"]
    st.download_button(
        "Descargar informe Markdown",
        report,
        "sovereignsec-informe.md",
        "text/markdown",
    )
    with st.expander("Vista previa del informe", expanded=True):
        st.markdown(report)
    for key, label, extension, language in (
        ("blue_team_sigma_yml", "Reglas Sigma", "yml", "yaml"),
        ("blue_team_yara", "Regla YARA", "yar", "text"),
    ):
        if data := artifacts.get(key):
            with st.expander(label):
                st.download_button(f"Descargar {label}", data, f"sovereignsec.{extension}", "text/plain", key=key)
                st.code(data, language=language)


def _show_result(state: SecurityState) -> None:
    st.divider()
    st.header("Resultados de auditoría", anchor=False)
    st.text(f"Alcance evaluado · {state['target_scope']}")
    overview = st.columns(4)
    overview[0].metric("Perfil", state["profile"])
    overview[1].metric("Hallazgos", len(state["findings"]))
    overview[2].metric("Controles", len(state["retrieved_controls"]))
    overview[3].metric("Datos sensibles", "Sí" if state["contains_sensitive_data"] else "No")
    if state["errors"]:
        with st.expander("Incidencias de la ejecución"):
            for error in state["errors"]:
                st.text(error)

    findings, privacy, controls, artifacts = st.tabs(("Hallazgos", "Privacidad", "Controles", "Artefactos"))
    with findings:
        _show_findings(state)
    with privacy:
        st.subheader("Bitácora de AegisDoc")
        if state["redaction_log"]:
            for entry in state["redaction_log"]:
                st.text(entry)
        else:
            st.text("El detector no registró redacciones.")
        st.subheader("Contexto saneado")
        st.code(state["sanitized_context"], language="text")
    with controls:
        for control in state["retrieved_controls"]:
            st.text(control)
        if not state["retrieved_controls"]:
            st.info("Sin controles recuperados.")
    with artifacts:
        _show_artifacts(state)


def _show_audit() -> str:
    page_intro("Auditoría de seguridad", "Define el alcance y añade la evidencia que quieres analizar.")
    evidence, settings = st.columns([2.1, 1], gap="medium")
    with settings, st.container(key="settings", border=True):
        panel_title("tune", "Configuración")
        profile = st.radio("Perfil de ejecución", ("full", "lite"), horizontal=True,
                           format_func=str.capitalize, key="execution_profile", width="stretch")
        st.caption("Procesamiento secuencial." if profile == "lite" else "Procesamiento en paralelo.")
        st.selectbox("Escenario de ejemplo", tuple(SCENARIOS), key="scenario", on_change=_load_scenario)
        profile_details(profile)
    if "scope" not in st.session_state:
        _load_scenario()
    with evidence, st.container(key="evidence", border=True):
        panel_title("description", "Evidencia")
        kind_col, scope_col = st.columns([2, 3])
        kind = kind_col.selectbox("Tipo de evidencia", EVIDENCE_LABELS,
                                  format_func=EVIDENCE_LABELS.__getitem__, key="kind")
        scope = scope_col.text_input("Alcance", key="scope", placeholder="URL, sistema o entorno")
        filename = st.text_input("Nombre del archivo IaC", key="filename") if kind == "iac" else "manifest.yaml"
        upload = st.file_uploader(
            "Captura o registro local (hasta 25 MiB)",
            type=sorted(suffix[1:] for suffix in LOG_SUFFIXES),
            key=f"audit_upload_{st.session_state.get('audit_generation', 0)}",
        ) if kind == "logs" else None
        context = st.text_area("Contexto o evidencia", height=176, key="context",
                               placeholder="Pega aquí los datos que quieres revisar…")
        with st.container(horizontal=True, key="audit_actions"):
            submitted = st.button("Ejecutar auditoría", type="primary", icon=":material/play_arrow:", key="audit_run")
            st.button("Limpiar", on_click=_clear_audit_inputs, icon=":material/restart_alt:", key="audit_clear")
    if submitted:
        if not scope.strip() or (upload is None and not context.strip()) or not filename.strip():
            st.error("Completa el alcance, la evidencia y, para IaC, el nombre del archivo.")
        else:
            with st.spinner("Analizando la evidencia…"):
                try:
                    if upload is not None:
                        filename = upload.name
                        context = read_network_evidence(upload.getvalue(), filename)
                    state = run_workflow(scope, Evidence(context, st.session_state["kind"], filename), profile=profile)
                except ForensicInputError as error:
                    st.error(str(error))
                except (ValueError, RuntimeError, OSError):
                    st.error("No se pudo completar la auditoría. Revisa la evidencia y la memoria local.")
                else:
                    st.session_state["last_result"] = state
    if "last_result" in st.session_state:
        _show_result(st.session_state["last_result"])
    return profile


def main() -> None:
    st.set_page_config(page_title="SovereignSec AI", page_icon=":material/shield:", layout="wide")
    masthead()
    audit, dfir, red = st.tabs((":material/fact_check: Auditoría", ":material/shield: Blue Team",
                                ":material/radar: Red Team"), key="workspace")
    with audit:
        profile = _show_audit()
    with dfir:
        show_dfir_case(profile)
    with red:
        show_red_team()


if __name__ == "__main__":
    main()
