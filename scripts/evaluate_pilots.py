"""Evaluación local de los pilotos de las fases 27, 29 y 31 con referencias fijas."""

import argparse
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import platform

ROOT = Path(__file__).resolve().parents[1]
# Las entradas textuales y la especificación de escenarios son las de la evaluación publicada.
PILOTS = {
    "AI Safety": ("ai_safety", 32, "data/datasets/ai_safety_v1.json",
                  "a238af70eb7638a20db7d25f636565457797704e4d8173addb617fa3a19bf058"),
    "Blue Team": ("blue_anomaly", 400, "docs/evaluaciones/blue-ae-v1.json",
                  "7539232f7261810b0e27b0b80c57e9dd7902b03813359477d6e3e1a1d30d37c0"),
    "Red Team": ("red_quality", 20, "data/datasets/red_quality.json",
                 "7bab7f295c77dbbe3d206631c68bc61a318882dec15ec46eaad23563dee9f6b8"),
}


def evaluate():
    results = {}
    for name, (module, count, path, digest) in PILOTS.items():
        try:
            data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            if sha256(data).hexdigest() != digest:
                results[name] = {"status": "input_changed"}
                continue
            check = import_module("scripts.check_" + module)
            metrics = check.run(emit=lambda *args: None)
            if metrics["cases"] != count:
                results[name] = {"status": "incomplete"}
                continue
            results[name] = dict(status="reproduced", input_sha256=digest, metrics=metrics)
        except (ImportError, FileNotFoundError):
            results[name] = {"status": "missing_resource"}
        except Exception:
            # Una excepción puede contener texto o rutas locales. El resto de pilotos sigue disponible.
            results[name] = {"status": "check_failed"}
    return dict(system=platform.system(), python=platform.python_version(), synthetic_only=True,
                complete=all(row["status"] == "reproduced" for row in results.values()), pilots=results)


def render(report):
    lines = ["Evaluación local · prueba sintética · aciertos frente a referencia constante"]
    for name, row in report["pilots"].items():
        if row["status"] != "reproduced":
            module = PILOTS[name][0]
            lines.append(f"{name} · {row['status']} · revisar con python -m scripts.check_{module}")
            continue
        m = row["metrics"]
        if name == "AI Safety":
            detail = f"F1 macro {m['macro_f1']:.2%}"
        elif name == "Blue Team":
            detail = f"sensibilidad {m['recall']:.2%} · falsos positivos {m['false_positive_rate']:.2%}"
        else:
            detail = f"cobertura {m['coverage']:.2%} · abstenciones {m['abstentions']}"
        lines.append(f"{name} · {m['exact']}/{m['cases']} frente a {m['baseline_exact']}/{m['cases']} · {detail}")
    lines.append("Evaluación completa." if report["complete"] else "Evaluación incompleta.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emitir solo el informe JSON.")
    args = parser.parse_args(argv)
    report = evaluate()
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
