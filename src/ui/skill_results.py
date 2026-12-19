"""Resultados de una ejecución local o de un archivo de intercambio independiente."""

import streamlit as st
from pydantic import ValidationError

from src.services.skill_results import LABELS, SkillReport, describe, skill_report
from src.skills.catalog import AgentId
from src.state.security_state import SecurityState

MAX_REPORT_BYTES = 2 * 1024 * 1024


def show_report(report: SkillReport) -> None:
    st.caption(f"Perfil {report.profile} · Formato v{report.version}")
    for row in report.results:
        st.markdown(f"**{row.agent}** · `{row.skill_id}` · {LABELS[row.status]}")
        if row.output is not None:
            st.text(describe(row))
            if row.status == "ok":
                st.json(row.output.model_dump(mode="json"), expanded=False)


def show_local_results(state: SecurityState, agent: AgentId | None) -> None:
    title = "Resultados de skills" if agent else "Resultados de skills del último flujo completo"
    with st.expander(title, expanded=False):
        if state.get("profile") not in ("lite", "full") or not isinstance(state.get("artifacts"), dict):
            st.warning("El historial no tiene un perfil o resultados compatibles.")
            return
        report = skill_report(state["artifacts"], state["profile"], agent=agent)
        source = agent or "workflow"
        show_report(report)
        st.download_button(
            "Descargar resultados de skills (.json)", report.model_dump_json(indent=2).encode("utf-8"),
            file_name=f"skills_{source}.json", mime="application/json", key=f"skills_download_{source}",
        )


def show_imported_results() -> None:
    with st.expander("Consultar resultados de skills de otra ejecución", expanded=False):
        st.caption("Abre una exportación de la CLI o de una vista. El archivo se muestra aparte del caso actual.")
        st.code("python -m src.main run --profile lite --skills json > skills.json", language="shell")
        upload = st.file_uploader("Resultados JSON de hasta 2 MiB", type=["json"], key="skills_import")
        if upload is None:
            return
        if upload.size > MAX_REPORT_BYTES:
            st.warning("El archivo supera los 2 MiB.")
            return
        try:
            report = SkillReport.model_validate_json(upload.getvalue().decode("utf-8-sig"))
        except (ValidationError, UnicodeError):
            st.warning("Formato de resultados inválido o versión incompatible.")
            return
        show_report(report)
