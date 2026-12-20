"""Agente inteligente de clasificación contextual y anonimización con AegisDoc."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import cast

from src.agents._common import AgentRuntime
from src.agents._privacy_skills import summarize_redactions
from src.observability.tracing import document_agent
from src.state.security_state import Finding, FindingCategory, FindingSeverity, SecurityState

_CANDIDATE_RE = re.compile(
    r"\b[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+(?:\s+(?:de|del|la|las|los|y|[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+)){1,4}\b"
)
_TECH_PREFIXES = (
    "OWASP",
    "NIST",
    "ISO",
    "IEC",
    "CVE",
    "CWE",
    "MITRE",
    "ATT&CK",
    "SOC",
    "SIEM",
    "API",
    "LLM",
)
_NOISE_CANDIDATES = {
    "EDICTO",
    "EDICTO EXPEDIENTE",
    "PODER",
    "SE HACE SABER",
    "SUCESION",
    "SUCESIÓN",
    "ASUNTO",
    "CARACAS",
    "JUDICIAL",
}
_BANNER_LINE_RE = re.compile(r"^=+\s*ARCHIVO:.*?=+$", re.MULTILINE)
_MARKER_RE = re.compile(r"^\[[A-Z0-9_]+\]$")

_DECISION_CACHE: dict[str, tuple[str, ...]] = {}


def _cache_key(text: str, candidates: list[str]) -> str:
    payload = json.dumps({"text": text[:2000], "candidates": candidates}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _heuristic_classify(candidate: str) -> str:
    """Clasificación contextual rápida sin depender de listas enormes de stopwords."""
    stripped = candidate.strip()
    upper = stripped.upper()
    if upper in _NOISE_CANDIDATES or (stripped.isupper() and len(stripped.split()) == 1):
        return "technical_term"
    if any(upper == p or upper.startswith(f"{p} ") or upper.startswith(f"{p}-") for p in _TECH_PREFIXES):
        return "technical_term"
    if re.search(
        r"\b(?:top\s*10|csf|framework|standard|iso/\d+|llm\d+|a0\d|pr\.[a-z]{2})\b",
        stripped,
        re.IGNORECASE,
    ):
        return "technical_term"
    if re.search(
        r"\b(?:av(?:enida|\.)?|calle|urb(?:anizaci[oó]n|\.)?|sector|quinta|edif(?:icio|\.)?|piso|apto)\b",
        stripped,
        re.IGNORECASE,
    ):
        return "pii_address"
    return "pii_person"


def _llm_classify_candidates(text: str, candidates: list[str], runtime: AgentRuntime) -> dict[str, str]:
    """Usa el LLM local (con caché por hash) para decidir qué entidades anonimizar y cuáles conservar."""
    key = _cache_key(text, candidates)
    if key in _DECISION_CACHE:
        return dict(zip(candidates, _DECISION_CACHE[key], strict=True))

    decisions: dict[str, str] = {c: _heuristic_classify(c) for c in candidates}
    if runtime.llm is None or not candidates:
        _DECISION_CACHE[key] = tuple(decisions[c] for c in candidates)
        return dict(decisions)

    prompt = (
        "Eres un agente especialista en privacidad y anonimización (AegisDoc).\n"
        "Evalúa cada candidato extraído del texto y clasifícalo en UNA de estas etiquetas:\n"
        "- 'pii_person': nombre real de una persona natural que debe anonimizarse.\n"
        "- 'pii_address': dirección física real o ubicación específica que debe anonimizarse.\n"
        "- 'org_entity' o 'technical_term': institución pública, estándar, marco normativo (OWASP, NIST, ISO), "
        "sigla técnica o término de seguridad que NO es dato personal de un individuo.\n\n"
        "Responde ÚNICAMENTE con un objeto JSON válido mapeando cada candidato a su etiqueta.\n\n"
        f"Candidatos: {json.dumps(candidates, ensure_ascii=False)}\n"
        f"Contexto (máx. 1500 chars):\n{text[:1500]}"
    )
    try:
        raw = runtime.llm.generate(prompt, sensitivity="internal")
        match = re.search(r"\{.*\}", raw, flags=re.DOTALL)
        if match:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                valid_labels = {"pii_person", "pii_address", "org_entity", "technical_term"}
                for cand in candidates:
                    val = parsed.get(cand)
                    if isinstance(val, str) and val.strip() in valid_labels:
                        decisions[cand] = val.strip()
    except Exception:
        pass

    _DECISION_CACHE[key] = tuple(decisions[c] for c in candidates)
    return dict(decisions)


def _build_finding(
    *,
    title: str,
    severity: FindingSeverity,
    description: str,
    evidence_sanitized: str,
    remediation: str,
    frameworks: list[str],
    category: FindingCategory = "privacy",
) -> Finding:
    digest = hashlib.sha256(f"{title}:{evidence_sanitized}".encode("utf-8")).hexdigest()[:10]
    return cast(
        Finding,
        {
            "id": f"aegis-{digest}",
            "agent": "aegis_agent",
            "category": category,
            "severity": severity,
            "title": title,
            "description": description,
            "evidence_sanitized": evidence_sanitized,
            "remediation": remediation,
            "frameworks": frameworks,
        },
    )


def make_aegis_verifier(runtime: AgentRuntime, source_text: str):
    """Construye un verificador contextual compatible con AegisDoc(entity_verifier=...)."""

    def verify(entity_text: str, _context: str) -> bool:
        classification = _llm_classify_candidates(source_text, [entity_text], runtime).get(
            entity_text, _heuristic_classify(entity_text)
        )
        return classification in {"pii_person", "pii_address"}

    return verify


@document_agent("aegis")
def run_aegis_agent(
    state: SecurityState,
    runtime: AgentRuntime,
    *,
    raw_text: str = "",
) -> SecurityState:
    """Ejecuta el agente inteligente de privacidad sobre el estado de seguridad."""
    artifacts = dict(state.get("artifacts") or {})
    errors = list(state.get("errors") or [])
    findings = list(state.get("findings") or [])
    redaction_log = list(state.get("redaction_log") or [])

    working_text = (raw_text or state.get("sanitized_context") or "").strip()
    if not working_text:
        summarize_redactions(runtime, (), artifacts)
        artifacts["aegis_agent"] = json.dumps(
            {
                "mode": "smart",
                "llm_enabled": runtime.llm is not None,
                "candidates_evaluated": 0,
                "redacted_entities": [],
                "preserved_entities": [],
            },
            ensure_ascii=False,
        )
        return {**state, "artifacts": artifacts}

    scan_text = _BANNER_LINE_RE.sub("", working_text)
    candidates: list[str] = []
    seen: set[str] = set()
    for match in _CANDIDATE_RE.finditer(scan_text):
        cand = match.group(0).strip()
        if not cand or cand in seen or _MARKER_RE.match(cand) or cand.upper() in _NOISE_CANDIDATES:
            continue
        seen.add(cand)
        candidates.append(cand)
        if len(candidates) >= 25:
            break

    try:
        classifications = _llm_classify_candidates(scan_text, candidates, runtime)
    except Exception:
        errors.append("aegis_agent: clasificación contextual no disponible.")
        classifications = {c: _heuristic_classify(c) for c in candidates}

    redacted_entities: list[str] = []
    preserved_entities: list[str] = []
    contextual_counts: Counter[str] = Counter()
    updated_text = working_text

    for cand in candidates:
        label = classifications.get(cand, "technical_term")
        if label in ("pii_person", "pii_address"):
            category = "person_name" if label == "pii_person" else "address"
            marker = runtime.aegisdoc._extra_markers[category]
            updated_text, count = re.subn(rf"\b{re.escape(cand)}\b", marker, updated_text)
            if count:
                contextual_counts[category] += count
                redacted_entities.append(f"{category}: {count}")
        else:
            preserved_entities.append("org_entity" if label == "org_entity" else "technical_term")

    base_clean = runtime.aegisdoc.sanitize(updated_text, sensitivity="public")
    summarize_redactions(runtime, (*contextual_counts.items(), *base_clean.redaction_counts), artifacts)
    final_context = base_clean.sanitized_context
    has_sensitive = bool(
        state.get("contains_sensitive_data")
        or base_clean.contains_sensitive_data
        or bool(redacted_entities)
    )

    for entry in base_clean.redaction_log:
        tagged = f"AegisAgent · {entry}"
        if tagged not in redaction_log:
            redaction_log.append(tagged)
    if redacted_entities:
        agent_entry = f"AegisAgent · entities_redacted: {len(redacted_entities)}"
        if agent_entry not in redaction_log:
            redaction_log.append(agent_entry)

        findings.append(
            _build_finding(
                title="Entidades sensibles clasificadas y anonimizadas por AegisAgent",
                severity="medium",
                description=(
                    "Se identificaron entidades personales o de ubicación en el contexto y se anonimizaron "
                    "conservando términos técnicos y marcos normativos."
                ),
                evidence_sanitized=", ".join(redacted_entities[:8]),
                remediation="Mantener anonimización contextual previa al envío de prompts, logs o reportes.",
                frameworks=["ISO/IEC 27001 A.5.34", "ISO/IEC 42001 A.5.2", "OWASP LLM02:2025"],
            )
        )

    artifacts["aegis_agent"] = json.dumps(
        {
            "mode": "smart",
            "llm_enabled": runtime.llm is not None,
            "candidates_evaluated": len(candidates),
            "redacted_entities": redacted_entities,
            "preserved_entities": preserved_entities,
        },
        ensure_ascii=False,
    )

    runtime.analyze_document("aegis", has_sensitive, artifacts, errors)
    return {
        **state,
        "sanitized_context": final_context,
        "contains_sensitive_data": has_sensitive,
        "redaction_log": redaction_log,
        "findings": findings,
        "artifacts": artifacts,
        "errors": errors,
    }
