"""Modelado defensivo de amenazas a partir de evidencia suministrada."""

from hashlib import sha256
from pathlib import Path

from src.agents._common import AgentRuntime
from src.agents._domain_documents import validate_report
from src.observability.tracing import document_agent
from src.red_team.correlation import Fact, Scorer, Source, correlate
from src.red_team.executor.wsl_executor import kali_check, local_digest
from src.red_team.reporting import publish, to_blue_case
from src.red_team.scope import ScopePolicy
from src.red_team.tools import JSON_FORMATS, parse_export
from src.state.security_state import SecurityState
from src.tools.memory_forensics import resolve_local_path
from src.tools.red_wrappers import review_http_snapshot


def _local(path: Path | str) -> None:
    if str(path).replace("\\", "/").startswith("//"):
        raise ValueError("Se requiere una ruta de disco local.")


def _read(path: Path | str, limit: int) -> bytes:
    _local(path)
    file = resolve_local_path(path)
    if not file.is_file():
        raise ValueError("Se esperaba un archivo regular.")
    with file.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Archivo vacío o demasiado grande.")
    return data


def load_scope(path: Path) -> ScopePolicy:
    return ScopePolicy.model_validate_json(_read(path, 65536))


def analyze_exports(policy: ScopePolicy, inputs: list[tuple[str, str, str]], *,
                    distro: str | None = None, scorer: Scorer | None = None) -> tuple[list[Source], list[Fact]]:
    """Valida el lote completo antes de verificar los bytes o publicar una sesión."""
    if not isinstance(policy, ScopePolicy) or not 1 <= len(inputs) <= 12:
        raise ValueError("Se requiere una política y entre 1 y 12 exportaciones.")
    buffers = [(fmt, policy.require(target), _read(path, 4 * 1024**2)) for fmt, target, path in inputs]
    return analyze_buffers(policy, buffers, distro=distro, scorer=scorer)


def analyze_buffers(policy: ScopePolicy, inputs: list[tuple[str, str, bytes]], *,
                    distro: str | None = None, scorer: Scorer | None = None) -> tuple[list[Source], list[Fact]]:
    """Procesa la misma evidencia en memoria desde la CLI y Streamlit."""
    if not isinstance(policy, ScopePolicy) or not 1 <= len(inputs) <= 12:
        raise ValueError("Se requiere una política y entre 1 y 12 entradas.")
    pending = []
    for fmt, target, data in inputs:
        target = policy.require(target)
        rows = parse_export(fmt, data, target, policy)
        pending.append((fmt, target, data, rows))

    imports = []
    for fmt, target, data, rows in pending:
        digest = sha256(data).hexdigest()
        check = local_digest(data) if distro is None else kali_check(distro, "sha256", data=data)
        expected = digest if distro is None else digest + "  -"
        if check.timed_out or check.exit_code != 0 or check.stdout != expected:
            raise RuntimeError("No se pudo verificar la integridad del archivo.")
        checks = [check]
        if distro is not None and fmt in JSON_FORMATS:
            validation = kali_check(distro, "json", data=data)
            if validation.timed_out or validation.exit_code != 0 or validation.stdout != '"object"':
                raise RuntimeError("No se pudo verificar el JSON con jq en WSL.")
            checks.append(validation)
        imports.append((Source(fmt, target, digest, len(data), tuple(checks)), rows))
    return [s for s, _ in imports], correlate(policy, imports, scorer)


def audit_exports(policy: ScopePolicy, inputs: list[tuple[str, str, str]], output: Path, *,
                  distro: str | None = None, scorer: Scorer | None = None) -> Path:
    _local(output)
    sources, facts = analyze_exports(policy, inputs, distro=distro, scorer=scorer)
    return publish(output, policy, sources, facts)


@document_agent("red_team")
def run_red_team(
    state: SecurityState, runtime: AgentRuntime, *, snapshot: str | None = None,
    policy: ScopePolicy | None = None, inputs: list[tuple[str, str, str]] | None = None,
) -> SecurityState:
    if inputs is not None or policy is not None:
        if not policy or not inputs or snapshot is not None:
            raise ValueError("Importar exportaciones requiere política y archivos, sin snapshot.")
        _, facts = analyze_exports(policy, inputs)
        findings = list(to_blue_case(facts).findings)
        updated = runtime.complete(
            state, agent="red_team", query="Auditoría de configuración y validación de evidencias",
            findings=findings, sensitivity="forensic",
        )
    else:
        findings = review_http_snapshot(
            state["sanitized_context"] if snapshot is None else snapshot,
            target_scope=state["target_scope"], aegisdoc=runtime.aegisdoc,
        )
        updated = runtime.complete(
            state, agent="red_team", query="OWASP Top 10 controles de acceso CORS y configuraciones inseguras",
            findings=findings,
        )
    validate_report(runtime, findings, updated["artifacts"])
    return updated
