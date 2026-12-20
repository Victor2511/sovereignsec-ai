"""CLI local de SovereignSec AI."""

import argparse
from dataclasses import asdict
import getpass
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.graph.scenarios import SCENARIOS
from src.agents.blue_team_case import add_case_evidence, answer_case, memory_plugins_for_question
from src.agents.red_team_agent import analyze_exports, audit_exports, load_scope
from src.red_team.advisor import answer_review
from src.red_team.executor.tool_manager import check_kali_tools
from src.red_team.tools import FORMATS
from src.graph.workflow import EVIDENCE_LABELS, Evidence, build_workflow, run_workflow
from src.runtime.dependencies import create_runtime
from src.runtime.profile_manager import load_profile
from src.services.skill_results import render_skills, skill_report
from src.tools.endpoint_image import analyze_endpoint_image
from src.tools.capture_forensics import analyze_capture
from src.tools.memory_forensics import (
    DEFAULT_DUMP_PLUGINS, MEMORY_PLUGINS, analyze_memory_dump, correlate_memory_domains,
    parse_volatility, register_memory_dump, resolve_local_path,
)
from src.tools.pcap_ingestor import CAPTURE_SUFFIXES, ForensicInputError, LOG_SUFFIXES, MAX_EVIDENCE_BYTES, read_network_evidence
from src.tools.reverse_exports import MAX_REVERSE_EXPORT_BYTES
from src.tools.sample_forensics import MAX_YARA_BYTES, analyze_sample


def _read_file(path: Path, limit: int = MAX_EVIDENCE_BYTES) -> bytes:
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def _dfir(options) -> int:
    case = ()
    question = options.question or "Informe forense"
    def progress(message):
        print(message, file=sys.stderr, flush=True)

    if options.ad1:
        case = add_case_evidence(case, analyze_endpoint_image(options.ad1))
    for filename in options.pcap:
        path = resolve_local_path(filename)
        case = add_case_evidence(case, analyze_capture(
            _read_file(path), path.name, stream_bytes=int(options.stream_mib * 1024 * 1024), progress=progress,
        ))
    if options.memory_dump:
        dump = register_memory_dump(options.memory_dump)
        plugins = tuple(options.memory_plugin or memory_plugins_for_question(question, options.mode) or DEFAULT_DUMP_PLUGINS)
        case = add_case_evidence(case, analyze_memory_dump(
            dump, symbols=options.memory_symbols, plugins=plugins, timeout=options.memory_timeout,
            progress=lambda plugin: progress(f"Volatility · windows.{plugin}"), tool_progress=progress,
        ))
    for spec in options.volatility:
        plugin, separator, filename = spec.partition("=")
        if not separator or not filename or plugin not in MEMORY_PLUGINS:
            raise ForensicInputError("Usa --volatility PLUGIN=ARCHIVO.json con un plugin compatible.")
        path = resolve_local_path(filename)
        case = add_case_evidence(case, parse_volatility(_read_file(path), path.name, plugin))
    if not options.sample and (options.yara or options.unpacked_sample or options.ghidra_export or
                               options.ida_export or options.native_upx or options.zip_password or options.sample_intel):
        raise ForensicInputError("Las opciones de análisis de muestras requieren --sample.")
    if path := options.sample:
        rules = _read_file(resolve_local_path(options.yara), MAX_YARA_BYTES) if options.yara else None
        exports = {tool: _read_file(resolve_local_path(export), MAX_REVERSE_EXPORT_BYTES)
                   for tool, export in (("Ghidra", options.ghidra_export), ("IDA", options.ida_export)) if export}
        copy = _read_file(resolve_local_path(options.unpacked_sample)) if options.unpacked_sample else None
        path = resolve_local_path(path)
        case = add_case_evidence(case, analyze_sample(
            _read_file(path), path.name, rules_text=rules, unpacked_data=copy,
            unpacked_filename=options.unpacked_sample.name if options.unpacked_sample else None, reverse_exports=exports,
            native_upx=options.native_upx, progress=progress,
            zip_password=getpass.getpass("Contraseña del ZIP: ") if options.zip_password else None,
            intelligence=_read_file(resolve_local_path(options.sample_intel), 256 * 1024) if options.sample_intel else None,
        ))
    if options.memory_dump:
        case = correlate_memory_domains(case, dump)
    if not case:
        raise ForensicInputError("Aporta una captura, una exportación de memoria o una muestra.")
    print(answer_case(case, question, mode=options.mode).text.rstrip())
    return 0


def _classify_document(options) -> int:
    from src.intelligence.deep_learning import DocumentClassifier
    from src.intelligence.deep_learning.inference import MAX_DOCUMENT_BYTES

    classifier = DocumentClassifier(load_profile(options.profile))
    if options.file is None or classifier.status != "ready":
        print(json.dumps({"status": classifier.status, "version": classifier.version}))
        available = classifier.status in ("ready", "disabled", "profile_disabled")
        return 0 if options.file is None and available else 1
    try:
        raw = _read_file(options.file, limit=MAX_DOCUMENT_BYTES)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError("Documento demasiado grande.")
        text = raw.decode("utf-8-sig")
    except (OSError, ValueError):
        print(json.dumps({"status": "invalid_input", "version": classifier.version}))
        return 1
    result = classifier.classify(text)
    print(json.dumps(asdict(result), ensure_ascii=False))
    return 0 if result.status == "ok" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SovereignSec AI v2.0")
    commands = parser.add_subparsers(dest="command")
    public = commands.add_parser("public-llm", help="Consulta aislada de texto público desde stdin.")
    public.add_argument("--provider", choices=("ollama", "deepseek"))
    public.add_argument("--profile", choices=("lite", "full"))
    public.add_argument("--check", action="store_true", help="Validar configuración sin llamar al modelo.")
    public.add_argument("--confirm-public", action="store_true", help="Autorizar esta consulta pública en la nube.")
    check = commands.add_parser("check", help="Valida el perfil, la memoria local y el grafo.")
    check.add_argument("--profile", choices=("lite", "full"))
    classify = commands.add_parser("classify-document", help="Consulta o usa el clasificador documental local.")
    classify.add_argument("--profile", choices=("lite", "full"))
    classify.add_argument("--file", type=Path, help="Texto UTF-8 de hasta 64 KiB. Sin archivo, muestra el estado.")
    run = commands.add_parser("run", help="Analiza evidencia local e imprime el reporte Markdown.")
    run.add_argument("--profile", choices=("lite", "full"))
    run.add_argument("--mode", choices=("local", "hybrid", "cloud"))
    run.add_argument("--confirm-public", action="store_true",
                     help="Autoriza hasta siete envíos a DeepSeek de un archivo de notas públicas.")
    run.add_argument("--skills", nargs="?", const="text", choices=("text", "json"),
                     help="Añade resultados al informe o emite solo JSON con --skills json.")
    run.add_argument("--scenario", choices=tuple(SCENARIOS), default="SovereignSec AI")
    run.add_argument("--scope", help="Alcance de la auditoría.")
    run.add_argument("--evidence-file", type=Path, help="Captura PCAP/PCAPNG o archivo de evidencia.")
    run.add_argument("--kind", choices=tuple(EVIDENCE_LABELS), help="Formato del archivo de evidencia.")
    dfir = commands.add_parser("dfir", help="Consulta un caso Blue Team o genera su informe forense.")
    dfir.add_argument("--ad1", type=Path, help="Imagen lógica de endpoint por ruta local.")
    dfir.add_argument("--pcap", action="append", type=Path, default=[])
    dfir.add_argument("--volatility", action="append", default=[], metavar="PLUGIN=ARCHIVO.json")
    dfir.add_argument("--memory-dump", type=Path)
    dfir.add_argument("--memory-symbols", type=Path, help="Directorio confiable de símbolos locales de Volatility.")
    dfir.add_argument("--memory-plugin", action="append", choices=MEMORY_PLUGINS)
    dfir.add_argument("--memory-timeout", type=int, help="Segundos por plugin (30–900).")
    dfir.add_argument("--stream-mib", type=float, choices=(0.5, 1, 2, 4), default=2)
    dfir.add_argument("--sample", type=Path)
    dfir.add_argument("--zip-password", action="store_true", help="Solicita la contraseña ZIP sin mostrarla.")
    dfir.add_argument("--sample-intel", type=Path, help="Indicadores JSON con hash y fuente HTTPS.")
    dfir.add_argument("--unpacked-sample", type=Path, help="Copia descomprimida aportada para la muestra.")
    dfir.add_argument("--ghidra-export", type=Path, help="Exportación JSON normalizada de Ghidra.")
    dfir.add_argument("--ida-export", type=Path, help="Exportación JSON normalizada de IDA.")
    dfir.add_argument("--native-upx", action="store_true", help="Prueba UPX local o en Kali para una muestra de confianza.")
    dfir.add_argument("--yara", type=Path)
    dfir.add_argument("--question")
    dfir.add_argument("--mode", choices=("auto", "field", "report"), default="auto")
    audit = commands.add_parser("red-team", help="Consolidar exportaciones existentes sin tráfico de red.")
    audit.add_argument("--scope", type=Path, required=True)
    audit.add_argument("--input", nargs=3, action="append", required=True, metavar=("FORMATO", "ACTIVO", "ARCHIVO"),
                       help="Repetible. Formatos admitidos · " + ", ".join(FORMATS))
    audit.add_argument("--output", type=Path, default=Path("outputs/red_team"))
    audit.add_argument("--question", help="Consultar los hechos de las entradas sin escribir un nuevo informe.")
    audit.add_argument("--distro", help="Verificar los bytes por stdin en WSL. Por defecto se usa Python local.")
    diagnostic = commands.add_parser("check_kali_tools", help="Comprobar integridad SHA-256 y jq.")
    diagnostic.add_argument("--distro", default="kali-linux")
    diagnostic.add_argument("--scope", type=Path)
    diagnostic.add_argument("--install-jq", action="store_true", help="Requiere audit y auto_install en --scope.")
    options = parser.parse_args(argv)

    try:
        if options.command == "public-llm":
            from src.runtime.profile_manager import load_environment
            from src.intelligence.llm import ExternalInferenceBlocked, InferenceError
            from src.services.public_llm import MAX_CHARS, ask_public, public_client

            try:
                settings = load_environment()
                provider, model, _ = public_client(options.provider, profile=options.profile, environ=settings)
                if options.check:
                    print(f"{provider} · {model} · configuración local comprobada sin conexión al proveedor.")
                    return 0
                if provider == "deepseek" and not options.confirm_public:
                    parser.error("DeepSeek requiere --confirm-public para autorizar el envío y posible coste.")
                text = input("Consulta pública > ") if sys.stdin.isatty() else sys.stdin.read(MAX_CHARS + 1)
                print(ask_public(provider, text, confirmed=options.confirm_public, profile=options.profile,
                                 environ=settings))
                return 0
            except (ExternalInferenceBlocked, InferenceError, ValueError, EOFError) as error:
                print(str(error), file=sys.stderr)
                return 1
        if options.command == "classify-document":
            return _classify_document(options)
        if options.command == "check_kali_tools":
            policy = load_scope(options.scope) if options.scope else None
            result = check_kali_tools(options.distro, policy=policy, install_jq=options.install_jq)
            print(json.dumps(result, default=asdict, ensure_ascii=False, indent=2))
            return 0 if all(result[k] for k in ("local_sha256", "kali_sha256", "jq")) else 1
        if options.command == "red-team":
            if options.question is not None:
                _, facts = analyze_exports(load_scope(options.scope), options.input, distro=options.distro)
                print(answer_review(facts, options.question))
                return 0
            folder = audit_exports(load_scope(options.scope), options.input, options.output, distro=options.distro)
            print(folder.resolve())
            return 0
        if options.command == "dfir":
            return _dfir(options)
        profile = load_profile(getattr(options, "profile", None))
        if options.command != "run":
            runtime = create_runtime(profile)
            build_workflow(runtime, Evidence(""))
            runtime.store.query_controls("Control de acceso")
            print("SovereignSec AI v2.0")
            print(f"Perfil {profile.name} · {profile.execution_mode} · concurrencia {profile.max_concurrent_agents}")
            print("Grafo compilado y memoria local accesible.")
            from src.intelligence.llm.routing import mode_for
            from src.runtime.profile_manager import load_environment

            settings = load_environment()
            if mode_for(settings) == "cloud" and settings.get("LLM_PROVIDER") in ("ollama", "deepseek"):
                print("Modo nube. Solo se envían notas autorizadas. Comprueba DeepSeek con public-llm --provider deepseek --check.")
            elif runtime.llm is None:
                print("Proveedor LLM sin configuración válida.")
            else:
                print("Cliente LLM configurado. La prueba de conexión se realiza durante la corrida.")
            return 0

        scenario = SCENARIOS[options.scenario]
        evidence = scenario.evidence
        if options.evidence_file is not None:
            path = options.evidence_file
            suffix = path.suffix.lower()
            kind = "logs" if suffix in CAPTURE_SUFFIXES else options.kind or (
                "logs" if suffix in LOG_SUFFIXES else "notes"
            )
            if kind == "logs":
                content = read_network_evidence(_read_file(path), path.name)
            else:
                content = path.read_text(encoding="utf-8-sig")
            evidence = Evidence(content, kind, path.name)
        elif options.kind is not None:
            parser.error("--kind requiere --evidence-file.")

        if options.confirm_public and (not options.evidence_file or options.kind != "notes"
                                       or suffix not in (".txt", ".md") or evidence.kind != "notes"):
            parser.error("Usa --confirm-public solo con --kind notes y un archivo .txt o .md.")
        if options.mode or options.confirm_public:
            from src.intelligence.llm.routing import mode_for, select_mode
            from src.runtime.profile_manager import load_environment

            mode = options.mode or mode_for(load_environment())
            if mode == "cloud" and not options.confirm_public:
                parser.error("Para DeepSeek se requieren notas públicas y --confirm-public.")
            with select_mode(mode):
                scope = options.scope or ("Revisión documental" if options.kind == "notes" else scenario.target_scope)
                state = run_workflow(scope, evidence, profile=profile.name,
                                     public_notes=options.confirm_public, document_analysis=options.kind == "notes")
            if options.confirm_public and state["contains_sensitive_data"]:
                print("AegisDoc bloqueó el envío externo.", file=sys.stderr)
            if state["errors"]:
                print("Inferencia incompleta. Revisa la configuración del proveedor.", file=sys.stderr)
        else:
            state = run_workflow(options.scope or scenario.target_scope, evidence, profile=profile.name)
        results = skill_report(state["artifacts"], state["profile"]) if options.skills else None
        if results and options.skills == "json":
            print(results.model_dump_json(indent=2))
        else:
            print(state["artifacts"]["final_report_md"], end="")
            if results:
                print("\n\n" + render_skills(results))
        return 0
    except ForensicInputError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError) as exc:
        if options.command in {"red-team", "check_kali_tools"}:
            print(str(exc) if type(exc) is RuntimeError else
                  "Revisa el alcance, la política, los archivos y el formato de las exportaciones.", file=sys.stderr)
            return 1
        print("No se pudo completar la operación. Revisa el perfil, la evidencia y la memoria local.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
