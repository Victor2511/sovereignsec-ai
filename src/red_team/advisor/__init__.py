"""Consultas locales, comprobaciones de coherencia y copiloto LLM del expediente."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import ipaddress
import re
import unicodedata

from src.privacy.aegisdoc import Sensitivity
from src.red_team.advisor.tactical import TacticalSuggestion, build_tactical_plan
from src.red_team.correlation import Fact
from src.red_team.tools.inventory import declared_cves
from src.runtime.llm_client import LLMClient

__all__ = [
    "Discrepancy",
    "TacticalSuggestion",
    "answer_review",
    "ask_red_team_copilot",
    "build_tactical_plan",
    "discrepancies",
]


@dataclass(frozen=True)
class Discrepancy:
    subject: str
    states: tuple[str, ...]
    fact_ids: tuple[str, ...]


def discrepancies(facts: list[Fact]) -> list[Discrepancy]:
    groups = defaultdict(lambda: defaultdict(set))
    for f in facts:
        if svc := f.service:
            subject = f"{f.asset} · {svc.transport}/{svc.port}"
            groups[subject][svc.state].add(f.id)
    return [
        Discrepancy(subject, tuple(sorted(states)), tuple(sorted(set.union(*states.values()))))
        for subject, states in sorted(groups.items())
        if len(states) > 1
    ]


def _format_tactical(suggestions: list[TacticalSuggestion]) -> str:
    if not suggestions:
        return "Sin servicios abiertos o con evidencia suficiente para sugerir comandos o hipótesis en el lote actual."
    lines = ["Sugerencias tácticas basadas en evidencia observada (requieren validación manual en laboratorio):"]
    for item in suggestions[:8]:
        lines.append(f"- {item.asset} · {item.service_summary} ({item.fact_id})")
        for hyp in item.hypotheses:
            lines.append(f"  Hipótesis: {hyp}")
        for cmd in item.suggested_commands:
            lines.append(f"  Comando sugerido: {cmd}")
        if item.kill_chain_phases or item.mitre_techniques:
            phases = ", ".join(item.kill_chain_phases)
            techniques = " · ".join(item.mitre_techniques)
            lines.append(f"  Marcos: Kill Chain [{phases}] · MITRE [{techniques}]")
        lines.append(f"  Nota: {item.verification_note}")
    if len(suggestions) > 8:
        lines.append(f"{len(suggestions) - 8} sugerencias adicionales disponibles en el plan táctico.")
    return "\n".join(lines)


def answer_review(facts: list[Fact], question: str) -> str:
    """Las preguntas filtran hechos existentes y orientan el análisis. No se interpretan como órdenes."""
    q = unicodedata.normalize("NFKD", question.casefold()).encode("ascii", "ignore").decode()
    if not q.strip() or len(question) > 512:
        return "Escribe una consulta de hasta 512 caracteres."
    totals = Counter(f.confidence for f in facts)
    overview = (
        f"{len(facts)} registros · {totals['observed']} observados · {totals['reported']} declarados · "
        f"{totals['inferred']} inferidos · {totals['validated']} validados en captura."
    )
    codes = set(declared_cves(question))
    port = re.search(r"\b(puerto|port|tcp|udp|sctp)[ /:]+(\d{1,5})\b", q)
    selected = facts
    addresses = set()
    for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}\b|[a-f0-9]*:[a-f0-9]*:[a-f0-9:]*", q):
        try:
            addresses.add(str(ipaddress.ip_address(token)))
        except ValueError:
            return "Dirección inválida en la consulta."
    if addresses:
        selected = [f for f in selected if f.host in addresses]
        if not selected:
            return "Sin registros para esa dirección en el lote autorizado."
    if port:
        selected = [
            f
            for f in selected
            if f.service
            and f.service.port == int(port[2])
            and (port[1] in {"puerto", "port"} or f.service.transport == port[1])
        ]
    if re.search(r"discrep|contradic|conflict", q):
        differences = discrepancies(selected)
        if not differences:
            return "Sin discrepancias de estado entre los registros de servicios consultados."
        lines = ["Estados distintos. Coteja fechas, origen y registro de cambios antes de decidir cuál es vigente."]
        for d in differences[:10]:
            lines.append(f"- {d.subject} · {', '.join(d.states)} · {', '.join(d.fact_ids[:4])}")
        return "\n".join(lines)
    if re.search(r"\b(suger\w*|comandos?|hipotesis|vector\w*|probar\w*|explorar\w*|pasos?|siguiente|next)\b", q):
        return _format_tactical(build_tactical_plan(selected))
    prefix = ""
    if "cve" in q:
        selected = [f for f in selected if f.cves and (not codes or codes.intersection(f.cves))]
        prefix = "Solo referencias explícitas. La aplicabilidad requiere comprobar los parches del activo."
    elif re.search(r"mitre|att&ck|kill chain|marco|tecnica", q):
        selected = [f for f in selected if f.frameworks]
        prefix = "Contexto de detección. La clasificación no confirma actividad hostil."
    elif re.search(r"autentic|rechazo|deneg|authentication", q):
        selected = [f for f in selected if f.kind == "auth_error"]
    elif re.search(r"confirmad|validad|verified|confirmed", q):
        selected = [f for f in selected if f.confidence == "validated"]
    elif re.search(r"pendiente|hipotesis|inferid|pending", q):
        selected = [f for f in selected if f.confidence in {"inferred", "reported"}]
    elif re.search(r"puerto|servicio|port\b|service", q):
        selected = [f for f in selected if f.kind == "service"]
    elif not addresses and not port and not re.search(r"estado|resumen|status|priori|siguiente|remedia|evidencia|next", q):
        return "Consulta el estado, prioridades, puertos, discrepancias, autenticación, CVE, marcos, pendientes o sugerencias."
    if not selected:
        return "Sin evidencia coincidente en el lote revisado. Esto no descarta exposición."
    lines = [prefix or (overview if selected is facts else f"{len(selected)} registros coincidentes.")]
    for f in selected[:8]:
        lines.extend((f"- {f.asset} · {f.status} · {f.excerpt}", f"  {f.remediation}"))
        if f.closure:
            lines.append("  " + f.closure)
        if f.frameworks:
            lines.append("  " + " · ".join(f.frameworks))
        lines.append(f"  {f.id} · {f.references[0]}")
    if len(selected) > 8:
        lines.append(f"{len(selected) - 8} registros adicionales en el informe.")
    return "\n".join(lines)


def ask_red_team_copilot(
    llm: LLMClient,
    question: str,
    *,
    asset: str = "",
    facts: list[Fact] | None = None,
    attachment_summary: str = "",
    history: list[tuple[str, str]] | None = None,
    sensitivity: Sensitivity = "internal",
) -> str:
    """Consulta a pentest-coder (u otro LLM configurado) usando LLMClient.generate."""
    fact_list = facts or []
    plan = build_tactical_plan(fact_list)[:4]
    context_lines = [f"Activo objetivo: {asset or 'no especificado'}"]
    if fact_list:
        context_lines.append("Hallazgos principales:")
        for f in fact_list[:8]:
            context_lines.append(f"- [{f.confidence}] {f.asset} · {f.excerpt} (score={f.score})")
    if plan:
        context_lines.append("Hipótesis tácticas base:")
        for item in plan:
            context_lines.append(f"- {item.service_summary}: {', '.join(item.hypotheses)}")
    if attachment_summary.strip():
        context_lines.append("Evidencia adjunta:\n" + attachment_summary.strip()[:4500])
    if history:
        valid_turns = [
            (u, a) for u, a in history[-3:]
            if not a.startswith(("No se pudo consultar el modelo local", "No se pudo consultar DeepSeek"))
        ]
        if valid_turns:
            context_lines.append(
                "Turnos recientes:\n"
                + "\n".join(f"Usuario: {u[:300]}\nAsistente: {a[:350]}" for u, a in valid_turns)
            )

    prompt = (
        "Copiloto técnico de Red Team para pentesting autorizado y laboratorio.\n"
        "Separa OBSERVADO vs HIPÓTESIS a verificar, da comandos exactos y mapea Kill Chain y MITRE ATT&CK.\n\n"
        + "\n".join(context_lines)
        + f"\n\nConsulta:\n{question.strip()}"
    )
    return llm.generate(prompt, sensitivity=sensitivity)
