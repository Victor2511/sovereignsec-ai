"""CLI local de SovereignSec AI."""

import argparse
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.graph.scenarios import SCENARIOS
from src.graph.workflow import EVIDENCE_LABELS, Evidence, build_workflow, create_runtime, run_workflow
from src.runtime.profile_manager import load_profile


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SovereignSec AI v2.0")
    commands = parser.add_subparsers(dest="command")
    check = commands.add_parser("check", help="Valida el perfil, la memoria local y el grafo.")
    check.add_argument("--profile", choices=("lite", "full"))
    run = commands.add_parser("run", help="Analiza evidencia local e imprime el reporte Markdown.")
    run.add_argument("--profile", choices=("lite", "full"))
    run.add_argument("--scenario", choices=tuple(SCENARIOS), default="SovereignSec AI")
    run.add_argument("--scope", help="Alcance de la auditoría.")
    run.add_argument("--evidence-file", type=Path, help="Archivo de evidencia en UTF-8.")
    run.add_argument("--kind", choices=tuple(EVIDENCE_LABELS), help="Formato del archivo de evidencia.")
    options = parser.parse_args(argv)

    try:
        profile = load_profile(getattr(options, "profile", None))
        if options.command != "run":
            runtime = create_runtime(profile)
            build_workflow(runtime, Evidence(""))
            runtime.store.query_controls("Control de acceso")
            print("SovereignSec AI v2.0")
            print(f"Perfil {profile.name} · {profile.execution_mode} · concurrencia {profile.max_concurrent_agents}")
            print("Grafo compilado y memoria local accesible.")
            if runtime.llm is None:
                print("Proveedor LLM sin configuración válida.")
            else:
                print("Cliente LLM configurado. La prueba de conexión se realiza durante la corrida.")
            return 0

        scenario = SCENARIOS[options.scenario]
        evidence = scenario.evidence
        if options.evidence_file is not None:
            path = options.evidence_file
            kind = options.kind or "notes"
            evidence = Evidence(path.read_text(encoding="utf-8-sig"), kind, path.name)
        elif options.kind is not None:
            parser.error("--kind requiere --evidence-file.")

        state = run_workflow(options.scope or scenario.target_scope, evidence, profile=profile.name)
        print(state["artifacts"]["final_report_md"], end="")
        return 0
    except (OSError, ValueError, RuntimeError):
        print("No se pudo completar la operación. Revisa el perfil, la evidencia y la memoria local.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
