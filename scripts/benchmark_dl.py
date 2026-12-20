"""Microbenchmark local de CPU con entradas sintéticas y sin cambios de configuración."""

from hashlib import sha256
import json
from math import ceil
import platform
from statistics import median
from time import perf_counter_ns

from src.core import SkillContext, SkillRequest
from src.runtime.profile_manager import PROJECT_ROOT
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText
from src.skills.blue_team.log_anomaly import LogAnomaly, Windows
from src.skills.red_team.report_quality import Recommendations, ReportQuality


def measure(skill, payload, runs=20):
    ctx = SkillContext(agent_id=skill.ID.split(".")[0], skill_id=skill.ID, profile="lite")
    request = SkillRequest(context=ctx, payload=payload)
    times = []
    for i in range(runs + 1):
        start = perf_counter_ns()
        result = skill.execute(request).output
        elapsed = (perf_counter_ns() - start) / 1e6
        if (getattr(result, "unavailable", False) or getattr(result, "outcome", None) == "fallback"
                or "unavailable" in getattr(result, "decisions", ())):
            raise RuntimeError(f"Modelo no disponible para {skill.ID}. Comprueba pesos y dependencias.")
        if i == 0:
            reference = result
            first = elapsed
        else:
            if result != reference:
                raise RuntimeError(f"Resultados inestables en {skill.ID}.")
            times.append(elapsed)
    return dict(first_ms=round(first, 4), runs=runs, median_ms=round(median(times), 4),
                p95_ms=round(sorted(times)[ceil(.95 * runs) - 1], 4),
                output_sha256=sha256(reference.model_dump_json().encode()).hexdigest())


def benchmark():
    test = json.loads((PROJECT_ROOT / "data/datasets/red_quality.json").read_bytes())["test"]
    texts = tuple(test["specific"][:4] + test["vague"][:4])
    return dict(
        system=platform.system(), python=platform.python_version(),
        measurements={
            "safety": measure(ClassifyDL(), SafetyText(sanitized="Resume el calendario del equipo.")),
            "red_unique": measure(ReportQuality(), Recommendations(texts=texts)),
            "red_repeated": measure(ReportQuality(), Recommendations(texts=texts[:2] * 4)),
            "blue_unique": measure(LogAnomaly(), Windows(
                values=tuple((0., .9, 7. + i / 50, 10., .2, .3) for i in range(50)),
                ignored=0, remainder=0, truncated=False)),
            "blue_repeated": measure(LogAnomaly(), Windows(values=((0., .9, 8., 10., .2, .3),) * 50,
                                                   ignored=0, remainder=0, truncated=False)),
        },
    )


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
