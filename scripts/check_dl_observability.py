"""Demostración aislada de la auditoría de los tres pilotos sobre datos sintéticos."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.core import SkillContext, SkillRequest
from src.observability import audit_log
from src.observability.metrics import summary
from src.observability.tracing import observe
from src.skills import load_executor
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText
from src.skills.blue_team.log_anomaly import LogAnomaly, Windows
from src.skills.red_team.report_quality import Recommendations, ReportQuality


def run():
    cases = {
        ClassifyDL.ID: SafetyText(sanitized="Resume el calendario del equipo."),
        LogAnomaly.ID: Windows(values=((0., .9, 8., 10., .2, .3),), ignored=0, remainder=0, truncated=False),
        ReportQuality.ID: Recommendations(texts=("Añadir la fecha de revisión a cada acta.",)),
    }
    with TemporaryDirectory() as directory:
        root = Path(directory)
        config = root / "config"
        config.mkdir()
        (config / "logging.yaml").write_text("document_audit: true", encoding="utf8")
        (config / "skills.yaml").write_text("skills:\n" + "".join(
            f"  {key}: {{enabled: true, profiles: [lite]}}\n" for key in cases), encoding="utf8")
        (config / "agents.yaml").write_text("agents:\n" + "".join(
            f"  {key.split('.')[0]}: {{enabled: true, skills: [{key}]}}\n" for key in cases), encoding="utf8")
        executor = load_executor(config)
        with patch.object(audit_log, "ROOT", root), patch.object(audit_log, "AUDIT", root / "demo.jsonl"):
            with observe("workflow", "lite"):
                for key, payload in cases.items():
                    agent = key.split(".")[0]
                    ctx = SkillContext(agent_id=agent, profile="lite", skill_id=key)
                    executor.execute(SkillRequest(context=ctx, payload=payload), agent_id=agent, profile="lite")
            return summary(dl=True)


if __name__ == "__main__":
    report = run()
    for group in report["groups"]:
        stats = group["dl"]
        print(f"{group['operation']} · {group['version']} · inferencias {stats['inferred']} · "
              f"respaldo {stats['fallback']} · duración {group['mean_ms']:.2f} ms")
    if len(report["groups"]) != 3 or any(not g["dl"]["inferred"] for g in report["groups"]):
        raise SystemExit("Demo incompleta. Revisa los pesos y las dependencias locales.")
