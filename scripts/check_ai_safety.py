"""Comprueba el piloto publicado sobre los 32 casos reservados sin cambiar permisos."""

import argparse
import json
import platform

import numpy as np

from scripts.train_ai_safety import dataset, measure
from src.core import SkillContext, SkillRequest
from src.runtime.profile_manager import PROJECT_ROOT
from src.intelligence.deep_learning.ai_safety import LABELS
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText


def run(demo=False, *, emit=print):
    skill = ClassifyDL()
    context = SkillContext(agent_id="ai_safety", profile="lite", skill_id=skill.ID)
    cases = dataset()["test"]
    expected = json.loads((PROJECT_ROOT / "docs/evaluaciones/ai-safety-v1.json").read_bytes())
    correct = 0
    predictions = []
    if demo:
        emit("AI Safety · E5 local · ejemplos sintéticos de la prueba reservada")
    for i, ((text, flags), reference) in enumerate(zip(cases, expected["predictions"], strict=True), 1):
        request = SkillRequest[SafetyText](context=context, payload=SafetyText(sanitized=text))
        result = skill.execute(request).output
        if result.outcome not in ("review", "abstain") or list(result.labels) != reference:
            raise RuntimeError(f"Revisar inferencia en el caso {i} ({result.outcome}).")
        target = [label for label, flag in zip(LABELS, flags, strict=True) if flag]
        predictions.append([label in result.labels for label in LABELS])
        correct += set(target) == set(result.labels)
        if demo:
            emit(f"\n{i}. {text}")
            emit("   Esperado ·", ", ".join(target) or "sin riesgo etiquetado")
            emit("   Modelo   ·", ", ".join(result.labels) or "abstención")
    if correct != expected["exact"]:
        raise RuntimeError("Diferencia en las etiquetas de prueba.")
    if demo:
        emit(f"\nCoincidencia exacta · {expected['exact']}/{len(cases)}. F1 macro · {expected['macro_f1']:.3f}")
    emit(platform.system(), platform.python_version(), len(cases), "predicciones reproducidas.")
    y = np.array([flags for _, flags in cases])
    pred = np.array(predictions)
    by_label = {label: measure(y[:, i], pred[:, i]) for i, label in enumerate(LABELS)}
    return dict(cases=len(cases), exact=correct, by_label=by_label,
                macro_f1=sum(row["f1"] for row in by_label.values()) / len(LABELS),
                baseline_exact=int((y.sum(axis=1) == 0).sum()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Mostrar todos los aciertos y errores del piloto.")
    run(parser.parse_args().demo)
