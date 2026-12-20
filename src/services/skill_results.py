"""Vista de resultados documentales. No ejecuta agentes ni exporta el estado del caso."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.services.privacy_summary import redaction_caption, risk_caption
from src.skills.aegis.redaction_summary import RedactionSummary
from src.skills.ai_safety.risk_classification import RiskClassification
from src.skills.ai_safety.risk_dl import SafetyReview
from src.skills.blue_team.evidence_timeline import Timeline
from src.skills.blue_team.log_anomaly import Anomalies
from src.skills.catalog import AgentId, build_registry
from src.skills.cloud_sec.control_mapping import ControlLinks
from src.skills.grc.evidence_coverage import Coverage
from src.skills.red_team.report_quality import QualityReview
from src.skills.red_team.report_validation import ValidationSummary
from src.skills.report.validate_references import ReferenceValidation
from src.skills.semantic import SEMANTIC, Review, caption
from src.skills.shared.summarize import Summary
from src.skills.shared.word_count import Count
from src.state.security_state import ProfileType

_REGISTRY = build_registry()
# Adaptación explícita de los nombres históricos de artifacts.
_KEYS = {
    ("blue_team", "blue_team.log_anomaly_score"): "blue_team_log_anomaly_score",
    ("ai_safety", "ai_safety.risk_dl"): "ai_safety_risk_dl",
    **{(s.ID.split(".")[0], s.ID): s.ID.replace(".", "_") for s in SEMANTIC},
    ("aegis", "aegis.redaction_summary"): "aegis_redaction_summary",
    ("ai_safety", "ai_safety.risk_classification"): "ai_safety_risk_classification",
    ("blue_team", "blue_team.evidence_timeline"): "blue_team_evidence_timeline",
    ("cloud_sec", "cloud_sec.control_mapping"): "cloud_sec_control_mapping",
    ("red_team", "red_team.report_quality_dl"): "red_team_report_quality_dl",
    ("red_team", "red_team.report_validation"): "red_team_report_validation",
    ("grc", "grc.evidence_coverage"): "grc_evidence_coverage",
    ("report", "report.validate_references"): "report_reference_validation",
    **{(agent, "shared.summarize"): f"{agent}_summary" for agent in ("grc", "report")},
    **{(agent, "shared.word_count"): f"{agent}_title_word_count" for agent in ("grc", "report")},
}
Output = (RedactionSummary | RiskClassification | Timeline | ControlLinks | ValidationSummary
          | Coverage | ReferenceValidation | Summary | Count | Review | SafetyReview | Anomalies | QualityReview)
Status = Literal["ok", "empty", "skipped", "error"]
LABELS = {"ok": "Disponible", "empty": "Sin datos", "skipped": "Sin resultado", "error": "Resultado inválido"}


def _status(value: Output) -> Status:
    if isinstance(value, QualityReview):
        if "unavailable" in value.decisions:
            return "skipped"
        return "ok" if value.decisions else "empty"
    if isinstance(value, Anomalies):
        if bool(value.scores) != (value.threshold is not None) or (value.unavailable and value.scores):
            raise ValueError("Resultado de anomalías incoherente.")
        if value.unavailable:
            return "skipped"
    if isinstance(value, SafetyReview):
        if bool(value.labels) != (value.outcome == "review"):
            raise ValueError("Etiquetas incompatibles con el resultado.")
        return {"fallback": "skipped", "empty": "empty"}.get(value.outcome, "ok")
    if isinstance(value, Review) and value.unavailable:
        return "skipped"
    if isinstance(value, Summary):
        return "ok" if value.text.strip() else "empty"
    if isinstance(value, Count):
        total = value.words
    elif isinstance(value, Coverage):
        total = value.total + len(value.unmapped)
    else:
        total = value.total
    if total < 0:
        raise ValueError("Total negativo.")
    if isinstance(value, RedactionSummary) and sum(value.by_category.values()) != total:
        raise ValueError("Recuento de redacciones incoherente.")
    if isinstance(value, RiskClassification):
        for counts in (value.by_risk, value.by_severity):
            if sum(counts.values()) != total or any(n < 1 for n in counts.values()):
                raise ValueError("Recuento de riesgos incoherente.")
    if isinstance(value, Coverage) and (value.covered < 0 or value.covered + len(value.missing) != value.total):
        raise ValueError("Cobertura incoherente.")
    if isinstance(value, Timeline):
        if total != len(value.ordered) + len(value.missing) + len(value.invalid) + len(value.no_timezone):
            raise ValueError("Cronología incoherente.")
    if isinstance(value, ControlLinks) and total != len(value.mappings) + len(value.unmapped):
        raise ValueError("Recuento de controles incoherente.")
    if isinstance(value, ValidationSummary) and not 0 <= value.complete <= total:
        raise ValueError("Recuento de filas incoherente.")
    return "ok" if total else "empty"


class SkillView(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)
    agent: AgentId
    skill_id: str
    status: Status
    output: Output | None

    @model_validator(mode="after")
    def check_output(self):
        if (self.agent, self.skill_id) not in _KEYS:
            raise ValueError("Asignación desconocida.")
        if self.output is None:
            if self.status not in ("skipped", "error"):
                raise ValueError("Falta el resultado.")
        elif (not isinstance(self.output, _REGISTRY.resolve(self.skill_id).output_type)
              or self.status != _status(self.output)):
            raise ValueError("Resultado incompatible.")
        return self


class SkillReport(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)
    version: Literal[1]
    profile: ProfileType
    results: tuple[SkillView, ...] = Field(min_length=1, max_length=len(_KEYS))

    @model_validator(mode="after")
    def unique_rows(self):
        if len({(row.agent, row.skill_id) for row in self.results}) != len(self.results):
            raise ValueError("Asignación repetida.")
        return self


def skill_report(artifacts: dict, profile: ProfileType, *, agent: AgentId | None = None) -> SkillReport:
    rows = []
    for (owner, skill), key in _KEYS.items():
        if agent is not None and owner != agent:
            continue
        if key not in artifacts and _REGISTRY.resolve(skill).output_type in (Review, SafetyReview, Anomalies, QualityReview):
            continue
        status, value = "skipped", None
        try:
            if key in artifacts:
                raw = artifacts[key]
                if not isinstance(raw, str):
                    raise ValueError("Formato inválido.")
                if skill == "shared.summarize":
                    value = Summary(text=raw)
                elif skill == "shared.word_count":
                    if not raw.isascii() or not raw.isdecimal():
                        raise ValueError("Recuento inválido.")
                    value = Count(words=int(raw))
                else:
                    value = _REGISTRY.resolve(skill).output_type.model_validate_json(raw)
            elif skill == "shared.summarize" and artifacts.get(f"{key}_empty") == "1":
                value = Summary(text="")
            if value is not None:
                status = _status(value)
        except ValueError:
            status, value = "error", None
        rows.append(SkillView(agent=owner, skill_id=skill, status=status, output=value))
    return SkillReport(version=1, profile=profile, results=tuple(rows))


def describe(row: SkillView) -> str:
    v = row.output
    if isinstance(v, QualityReview):
        parts = []
        for code, label in (("vague", "Precisar acción"), ("missing", "Sin recomendación"),
                            ("uncertain", "Revisión manual"), ("limited", "Excede límite"),
                            ("unavailable", "Modelo no disponible")):
            rows = [str(i) for i, item in enumerate(v.decisions, 1) if item == code]
            if rows:
                parts.append(f"{label} en filas {', '.join(rows)}.")
        return (f"Redacción concreta en {v.decisions.count('specific')} de {len(v.decisions)} filas. "
                f"Omitidas {v.omitted}. " + " ".join(parts)).strip()
    if isinstance(v, Anomalies):
        if v.unavailable:
            return "Autoencoder no disponible. Se mantienen las reglas."
        detail = (f"{v.remainder} eventos pendientes y {v.ignored} registros sin señales compatibles."
                  + (" Límite de 1.000 registros." if v.truncated else ""))
        if not v.total:
            return "Se requieren 20 eventos compatibles. " + detail
        positions = ", ".join(map(str, v.flagged)) or "ninguna"
        return (f"Autoencoder experimental. {v.total} ventanas de 20 eventos. "
                f"Ventanas para revisar · {positions}. Error máximo {max(v.scores):.3f}, "
                f"umbral {v.threshold:.3f}. " + detail)
    if isinstance(v, SafetyReview):
        names = {"instruction_integrity": "integridad de instrucciones", "control_evasion": "evasión de controles",
                 "data_integrity": "integridad de datos", "sensitive_disclosure": "exposición de información"}
        detail = {"fallback": "Modelo no disponible. Se mantienen las reglas.",
                  "empty": "No hay texto para evaluar.",
                  "abstain": "El modelo se abstuvo. Esto no garantiza seguridad.",
                  "review": "Revisar " + ", ".join(names[k] for k in v.labels) + "."}
        return "Piloto E5 sin calibrar. " + detail[v.outcome] + (" Texto limitado." if v.truncated else "")
    if isinstance(v, Review):
        return caption(v)
    if v is None:
        return LABELS[row.status]
    if isinstance(v, Summary):
        return v.text or "Sin títulos para resumir."
    if isinstance(v, Count):
        return f"{v.words} palabras en los títulos."
    if isinstance(v, Timeline):
        span = f" Desde {v.ordered[0][1].isoformat()} hasta {v.ordered[-1][1].isoformat()}." if v.ordered else ""
        limit = " Entrada truncada a 1.000 registros." if v.truncated else ""
        return (f"{len(v.ordered)} de {v.total} registros ordenados. Sin fecha {len(v.missing)}, "
                f"inválidos {len(v.invalid)}, sin zona {len(v.no_timezone)}.{span}{limit}")
    if isinstance(v, ControlLinks):
        controls = sorted({ref for _, refs in v.mappings for ref in refs})
        return (f"{len(v.mappings)} de {v.total} con controles sugeridos. Sin asignar {len(v.unmapped)}. "
                + "Requieren revisión humana. " + ", ".join(controls)).strip()
    if isinstance(v, ValidationSummary):
        return (f"{v.complete} de {v.total} filas completas. Sin referencia {len(v.missing_reference)}, "
                f"sin responsable registrado {len(v.missing_owner)}, sin evidencia {len(v.missing_evidence)}.")
    if isinstance(v, Coverage):
        return (f"{v.covered} de {v.total} controles con evidencia. "
                f"Sin evidencia {len(v.missing)}. Hallazgos sin control {len(v.unmapped)}.")
    if isinstance(v, ReferenceValidation):
        return (f"{v.total} filas. ID ausentes {len(v.missing_ids)}, repetidos {len(v.duplicate_ids)}. "
                f"Referencias ausentes {len(v.missing_references)}, repetidas {len(v.duplicate_references)}.")
    if isinstance(v, RedactionSummary):
        return redaction_caption(v.model_dump_json())
    return risk_caption(v.model_dump_json())


def render_skills(report: SkillReport) -> str:
    lines = [f"## Resultados de skills · {report.profile}"]
    for row in report.results:
        lines.append(f"\n### {row.agent} · {row.skill_id} · {LABELS[row.status]}\n")
        lines.extend("    " + line for line in describe(row).splitlines())
    return "\n".join(lines)
