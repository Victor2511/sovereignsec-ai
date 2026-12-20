"""Reproduce la prueba sintética del piloto sin cambiar permisos del MVP."""

import argparse
import json
import platform

from src.core import SkillContext, SkillRequest
from src.runtime.profile_manager import PROJECT_ROOT
from src.skills.red_team.report_quality import Recommendations, ReportQuality

LABELS = {"specific": "concreta", "vague": "vaga", "uncertain": "revisión manual"}


def run(demo=False, *, emit=print):
    test = json.loads((PROJECT_ROOT / "data/datasets/red_quality.json").read_bytes())["test"]
    expected = json.loads((PROJECT_ROOT / "docs/evaluaciones/red-quality-v1.json").read_bytes())
    context = SkillContext(agent_id="red_team", profile="lite", skill_id=ReportQuality.ID)
    by_label = {}
    total = correct = uncertain = 0
    for label, items in test.items():
        request = SkillRequest(context=context, payload=Recommendations(texts=tuple(items)))
        decisions = ReportQuality().execute(request).output.decisions
        if "unavailable" in decisions:
            raise RuntimeError("Comprueba E5_MODEL_DIR, ONNX, tokenizers y los pesos de la capa local.")
        if list(decisions) != expected["predictions"][label]:
            raise RuntimeError("Las predicciones difieren de la evaluación publicada.")
        by_label[label] = {key: decisions.count(key) for key in LABELS}
        for text, decision in zip(items, decisions, strict=True):
            total += 1
            correct += decision == label
            uncertain += decision == "uncertain"
            if demo:
                emit(f"{text} · prevista {LABELS[label]} · resultado {LABELS[decision]}")
    emit(platform.system(), platform.python_version(), total, "decisiones reproducidas.")
    emit(f"Aciertos {correct} · Abstenciones {uncertain} · Errores {total - correct - uncertain}")
    return dict(cases=total, exact=correct, abstentions=uncertain, errors=total - correct - uncertain,
                coverage=(total - uncertain) / total, by_label=by_label, baseline_exact=len(test["vague"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    run(parser.parse_args().demo)
