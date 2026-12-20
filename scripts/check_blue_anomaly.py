"""Reproduce las decisiones publicadas y procesa registros sintéticos sin cambiar permisos."""

import argparse
import json
import platform

from scripts.train_blue_anomaly import generate
from src.core import SkillContext, SkillRequest
from src.runtime.profile_manager import PROJECT_ROOT
from src.skills.blue_team.log_anomaly import LogAnomaly, Windows
from src.tools.blue_windows import project


def sample():
    """Dos ventanas JSON sin datos de usuarios ni direcciones reales."""
    events = []
    for i in range(40):
        event = {"dst_ip": f"192.0.2.{1 + i % 6}", "dst_port": [443, 443, 80, 53][i % 4]}
        if i % 10:
            event["bytes_out"] = [1200, 4200, 6500, 12000, 32000][i % 5]
        if i == 32:
            event["bytes_out"] = 8000000
        events.append(event)
    return json.dumps(events)


def review(payload):
    context = SkillContext(agent_id="blue_team", profile="lite", skill_id=LogAnomaly.ID)
    request = SkillRequest[Windows](context=context, payload=payload)
    result = LogAnomaly().execute(request).output
    if result.unavailable:
        raise RuntimeError("Revisar modelo local.")
    return result


def run(demo=False, *, emit=print):
    report = json.loads((PROJECT_ROOT / "docs/evaluaciones/blue-ae-v1.json").read_bytes())
    scenarios = {}
    total = positives = detected = false_alarms = 0
    for i, (kind, expected) in enumerate(report["scenarios"].items()):
        x = generate(102 + i, expected["total"], kind)
        flags = []
        for start in range(0, len(x), 50):
            payload = Windows(values=tuple(tuple(row) for row in x[start:start + 50]),
                              ignored=0, remainder=0, truncated=False)
            result = review(payload)
            flags.extend(start + pos for pos in result.flagged)
        if flags != expected["positions"]:
            raise RuntimeError(f"Decisiones distintas en {kind}.")
        scenarios[kind] = dict(total=len(x), flagged=len(flags))
        total += len(x)
        if kind == "normal":
            false_alarms += len(flags)
        else:
            positives += len(x)
            detected += len(flags)
        if demo:
            emit(f"{kind} · {len(flags)}/{len(x)} ventanas señaladas")
    emit(platform.system(), platform.python_version(), total, "decisiones reproducidas.")
    if demo:
        result = review(project(sample()))
        emit(f"Ejemplo local · umbral {result.threshold:.3f}")
        for pos, value in enumerate(result.scores, 1):
            status = "revisar" if pos in result.flagged else "sin alerta"
            emit(f"Ventana {pos} · error {value:.3f} · {status}")
        emit("Señal estadística orientativa. No acredita un incidente.")
    return dict(cases=total, scenarios=scenarios, positives=positives, detected=detected,
                false_alarms=false_alarms, recall=detected / positives,
                false_positive_rate=false_alarms / (total - positives),
                f1=2 * detected / (positives + detected + false_alarms),
                exact=detected + total - positives - false_alarms, baseline_exact=total - positives)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    run(parser.parse_args().demo)
