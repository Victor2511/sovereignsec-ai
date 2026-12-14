"""Informes reproducibles y adaptadores a los contratos de Blue Team y Reporte."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from src.agents.report_agent import _literal
from src.privacy.aegisdoc import AegisDoc
from src.red_team.advisor import discrepancies
from src.red_team.correlation import Fact, Source
from src.red_team.remediation import REVIEWS
from src.red_team.scope import ScopePolicy
from src.tools._findings import FindingRule
from src.tools.dfir_evidence import CaseEvidence, Observation

_NOTES = (
    "Inventario importado. Los activos son referencias de auditoría y no IOCs de compromiso confirmado.",
    "Validado en la captura significa que se comprobó un valor de configuración en los datos aportados.",
    "Cadena de explotación sin acreditar. Los mapeos son orientativos. La prioridad no indica certeza.",
    "Los comandos registrados verifican archivos. Se desconoce cómo se generaron las exportaciones originales.",
    "En entradas sin identificador de destino, el vínculo con el activo procede de la declaración del operador.",
    "Los hallazgos declarados se clasifican por tema para su revisión. La prioridad es orientativa y no es CVSS.",
    "Los mapeos de MITRE ATT&CK y Cyber Kill Chain describen contexto de detección. No acreditan autoría, intención ni secuencia temporal.",
)


def _encode(value) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def topic(fact: Fact) -> str:
    if fact.kind.startswith("reported-"):
        return REVIEWS[fact.kind.removeprefix("reported-")].topic
    return fact.kind


def to_blue_case(facts: list[Fact]) -> CaseEvidence:
    data = _encode([asdict(f) for f in facts])
    doc = AegisDoc()
    observations, findings = [], []
    for f in facts:
        evidence = f"{f.asset} · {f.status} · {f.excerpt}"
        reference = f"{f.id} · {f.references[0]}"
        observations.append(Observation("audit_" + f.kind, evidence, reference,
                                        "inferred" if f.confidence in {"inferred", "reported"} else "observed"))
        severity = {"surface-cors": "medium", "surface-headers": "low"}.get(f.kind, "info")
        advice = f"{f.remediation} {f.closure}".strip()
        rule = FindingRule(f.id, severity, f"Auditoría · {topic(f)}", f.status, advice, f.frameworks)
        findings.append(rule.finding(agent="red_team", category="red_team", evidence=evidence + " · " + reference,
                                     aegisdoc=doc))
    return CaseEvidence("network", "facts.json", sha256(data).hexdigest(), len(data),
                        tuple(observations), _NOTES, tuple(findings))


def _markdown(session, policy, sources, facts):
    hosts = len({f.host for f in facts})
    counts = (f"{len(sources)} entrada{'s' if len(sources) != 1 else ''}",
              f"{hosts} activo{'s' if hosts != 1 else ''}",
              "1 observación consolidada" if len(facts) == 1 else f"{len(facts)} observaciones consolidadas")
    lines = ["# Informe de auditoría defensiva", "", "## Resumen ejecutivo", "",
             f"Sesión {session} · perfil {policy.profile} · " + " · ".join(counts) + ".",
             f"Prioridad más alta para revisión · {_literal(facts[0].asset)} · {_literal(facts[0].excerpt).rstrip('.')}.",
             "", "## Coherencia de la evidencia", ""]
    differences = discrepancies(facts)
    if differences:
        lines.append("Hay estados distintos. Revisar fechas, origen y cambios autorizados antes de asignar vigencia.")
        for d in differences:
            lines.append(f"- {_literal(d.subject)} · {', '.join(d.states)} · {', '.join(d.fact_ids)}")
    else:
        lines.append("Sin discrepancias de estado entre los registros de servicios aportados.")
    if codes := sorted({code for f in facts for code in f.cves}):
        lines.extend(["", "### CVE mencionadas · aplicabilidad sin verificar", "", ", ".join(codes)])
    lines.extend(["", "## Superficie documentada y controles", ""])
    for f in facts:
        lines.extend([f"### {_literal(f.asset)} · {topic(f)} · {f.score}/100", "",
                      f"**{f.status}** · {_literal(f.excerpt)} · {f.id}", "", f.remediation, ""])
        if f.closure:
            lines.extend([f"**Evidencia para el cierre** · {f.closure}", ""])
        if f.guidance_url:
            lines.append(f"- [Guía de OWASP]({f.guidance_url})")
        lines.extend(f"- {item}" for item in f.frameworks)
        lines.extend(f"- {_literal(ref)}" for ref in f.references)
        lines.append("")
    lines.extend(["## Integridad y ejecución", ""])
    for source in sources:
        lines.append(f"- {source.format} · {_literal(source.target)} · {source.size} bytes · SHA-256 {source.sha256}")
        for check in source.checks:
            lines.append(f"  - {check.timestamp} · {check.duration_ms} ms · salida {check.exit_code} · "
                         f"argv {_literal(json.dumps(check.argv))} · stdout SHA-256 {check.stdout_sha256}")
    return "\n".join([*lines, "", "## Alcance y limitaciones", "", *("- " + n for n in _NOTES), ""])


def render_bundle(policy: ScopePolicy, sources: list[Source], facts: list[Fact]) -> dict[str, bytes]:
    for item in [*sources, *facts]:
        policy.require(item.target if isinstance(item, Source) else item.asset)
    session = uuid4().hex
    report = {"schema": "audit.v1", "session": session, "profile": policy.profile,
              "policy_sha256": sha256(_encode(policy.model_dump(mode="json"))).hexdigest(),
              "sources": [asdict(s) for s in sources], "facts": [asdict(f) for f in facts],
              "discrepancies": [asdict(d) for d in discrepancies(facts)], "limitations": _NOTES}
    purple = {"schema": "purple.v1", "session": session, "case": asdict(to_blue_case(facts)),
              "sources": report["sources"], "assets": sorted({f.asset for f in facts}),
              "profile": policy.profile, "policy_sha256": report["policy_sha256"],
              "discrepancies": report["discrepancies"],
              "evidence": {f.id: {"references": f.references, "confidence": f.confidence, "cves": f.cves,
                                  "frameworks": f.frameworks, "asset": f.asset} for f in facts}}
    files = {"report.md": _markdown(session, policy, sources, facts).encode(),
             "report.json": _encode(report), "facts.json": _encode(report["facts"]),
             "purple.json": _encode(purple)}
    files["manifest.json"] = _encode({name: sha256(data).hexdigest() for name, data in files.items()})
    return files


def publish(root: Path, policy: ScopePolicy, sources: list[Source], facts: list[Fact]) -> Path:
    files = render_bundle(policy, sources, facts)
    session = json.loads(files["report.json"])["session"]
    root.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=root) as stage:
        folder = Path(stage) / session
        folder.mkdir(mode=0o700)
        for name, data in files.items():
            (folder / name).write_bytes(data)
        folder.rename(root / session)
    return root / session
