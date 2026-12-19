"""Comprueba el piloto publicado sobre los 32 casos reservados sin cambiar permisos."""

import argparse
import json
import platform

from scripts.train_ai_safety import dataset
from src.core import SkillContext, SkillRequest
from src.runtime.profile_manager import PROJECT_ROOT
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText


def run(demo=False):
    skill = ClassifyDL()
    context = SkillContext(agent_id="ai_safety", profile="lite", skill_id=skill.ID)
    cases = dataset()["test"]
    expected = json.loads((PROJECT_ROOT / "docs/evaluaciones/ai-safety-v1.json").read_bytes())
    if demo:
        print("AI Safety · E5 local · ejemplos sintéticos de la prueba reservada")
    for i, ((text, _), reference) in enumerate(zip(cases, expected["predictions"], strict=True), 1):
        request = SkillRequest[SafetyText](context=context, payload=SafetyText(sanitized=text))
        result = skill.execute(request).output
        if result.outcome not in ("review", "abstain") or list(result.labels) != reference:
            raise RuntimeError(f"Revisar inferencia en el caso {i} ({result.outcome}).")
        if demo:
            from src.intelligence.deep_learning.ai_safety import LABELS

            target = [label for label, flag in zip(LABELS, cases[i - 1][1], strict=True) if flag]
            print(f"\n{i}. {text}")
            print("   Esperado ·", ", ".join(target) or "sin riesgo etiquetado")
            print("   Modelo   ·", ", ".join(result.labels) or "abstención")
    if demo:
        print(f"\nCoincidencia exacta · {expected['exact']}/{len(cases)}. F1 macro · {expected['macro_f1']:.3f}")
    print(platform.system(), platform.python_version(), len(cases), "predicciones reproducidas.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Mostrar todos los aciertos y errores del piloto.")
    run(parser.parse_args().demo)
