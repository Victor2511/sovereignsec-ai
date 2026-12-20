"""Prueba local con pesos E5 reales y ejemplos sintéticos sin modificar permisos del MVP."""

import json
import platform

from src.core import SkillContext, SkillRequest
from src.skills.semantic import Comparison, SEMANTIC


def run():
    evidence = "Conservar y probar copias de seguridad de los datos."
    controls = ("ISO/IEC 27001:2022 A.8.13 | Copias de seguridad\n" + evidence,
                "NIST CSF 2.0 DE.CM-01 | Supervisar las redes para detectar eventos adversos.")
    statements = (evidence + " A.8.13", "No conservar copias de seguridad.", "Control inexistente A.99.99")
    results = {}
    for skill in SEMANTIC:
        agent = skill.ID.split(".")[0]
        context = SkillContext(agent_id=agent, profile="lite", skill_id=skill.ID)
        payload = Comparison(subjects=(evidence,) if agent == "grc" else statements,
                             sources=(evidence,) if skill.ID == "report.semantic_consistency" else controls)
        review = skill().execute(SkillRequest[Comparison](context=context, payload=payload)).output
        if review.unavailable:
            raise RuntimeError("Se requieren los pesos E5 de fase 25.")
        results[skill.ID] = review.model_dump(mode="json")
    return results


if __name__ == "__main__":
    print(json.dumps(dict(system=platform.system(), python=platform.python_version(), results=run()), indent=2))
