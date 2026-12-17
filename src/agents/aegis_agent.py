"""Agente inteligente de clasificación contextual y anonimización con AegisDoc."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from src.agents._common import AgentRuntime, append_error, make_finding, set_artifact
from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import SecurityState

_CANDIDATE_RE = re.compile(
    r"\b[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+(?:\s+(?:de|del|la|las|los|y|[A-ZÁÉÍÓÚÜÑ][A-Za-zÁÉÍÓÚÜÑ'\-]+)){1,4}\b"
)
_TECH_PREFIXES = ("OWASP", "NIST", "ISO", "IEC", "CVE", "CWE", "MITRE", "ATT&CK", "SOC", "SIEM", "API", "LLM")

_DECISION_CACHE: dict[str, dict[str, str]] = {}


def _cache_key(text: str, candidates: list[str]) -> str:
    payload = json.dumps({"text": text[:2000], "candidates": candidates}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _heuristic_classify(candidate: str) -> str:
    """Clasificación contextual rápida sin depender de listas enormes de stopwords."""
    stripped = candidate.strip()
    upper = stripped.upper()
    if any(upper == p or upper.startswith(f"{p} ") or upper.startswith(f"{p}-") for p in _TECH_PREFIXES):
        return "technical_term"
    if re.search(r"\b(?:top\s*10|csf|framework|standard|iso/\d+|llm\d+|a0\d|pr\.[a-z]{2})\b", stripped, re.IGNORECASE):
        return "technical_term"
    if re.search(r"\b(?:av(?:enida|\.)?|calle|urb(?:anizaci[oó]n|\.)?|sector|quinta|edif(?:icio|\.)?|piso|apto)\b", stripped, re.IGNORECASE):
        return "pii_address"
    return "pii_person"


def _llm_classify_candidates(text: str, candidates: list[str], runtime: AgentRuntime) -> dict[str, str]:
    """Usa el LLM local (con caché por hash) para decidir qué entidades anonimizar y cuáles conservar."""
    key = _cache_key(text, candidates)
    if key in _DECISION_CACHE:
        return dict(_DECISION_CACHE[key])

    decisions: dict[str, str] = {c: _heuristic_classify(c) for c in candidates}
    if runtime.llm is None or not candidates:
        _DECISION_CACHE[key] = decisions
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

    _DECISION_CACHE[key] = decisions
    return dict(decisions)


def make_aegis_verifier(runtime: AgentRuntime, source_text: str):
    """Construye un verificador contextual compatible con AegisDoc(entity_verifier=...)."""
    def verify(entity_text: str, _context: str) -> bool:
        classification = _llm_classify_candidates(source_text, [entity_text], runtime).get(
            entity_text, _heuristic_classify(entity_text)
        )
        return classification in {"pii_person", "pii_address"}

    return verify


def run_aegis_agent(
    state: SecurityState,
    runtime: AgentRuntime,
    *,
    raw_text: str = "",
) -> SecurityState:
    """Ejecuta el agente inteligente de privacidad sobre el estado de seguridad."""
    working_text = (raw_text or state.get("sanitized_context") or "").strip()
    if not working_text:
        return set_artifact(
            state,
            "aegis_agent",
            {
                "mode": "smart",
                "candidates_evaluated": 0,
                "redacted_entities": [],
                "preserved_entities": [],
            },
        )

    candidates: list[str] = []
    seen: set[str] = set()
    for match in _CANDIDATE_RE.finditer(working_text):
        cand = match.group(0).strip()
        if cand and cand not in seen:
            seen.add(cand)
            candidates.append(cand)
        if len(candidates) >= 25:
            break

    try:
        classifications = _llm_classify_candidates(working_text, candidates, runtime)
    except Exception as exc:
        state = append_error(state, f"aegis_agent: {exc}")
        classifications = {c: _heuristic_classify(c) for c in candidates}

    redacted_entities: list[str] = []
    preserved_entities: list[str] = []
    updated_text = working_text

    for cand in candidates:
        label = classifications.get(cand, "technical_term")
        if label == "pii_person":
            marker = runtime.aegisdoc._extra_markers.get("person_name", "[REDACTED_PERSON]")
            updated_text = re.sub(rf"\b{re.escape(cand)}\b", marker, updated_text)
            redacted_entities.append(f"{cand} -> {marker}")
        elif label == "pii_address":
            marker = runtime.aegisdoc._extra_markers.get("address", "[REDACTED_ADDRESS]")
            updated_text = re.sub(rf"\b{re.escape(cand)}\b", marker, updated_text)
            redacted_entities.append(f"{cand} -> {marker}")
        else:
            preserved_entities.append(f"{cand} ({label})")

    # Aplica siempre el saneamiento base de AegisDoc para secretos/tokens/PII estructurado.
    base_clean = runtime.aegisdoc.sanitize(updated_text, sensitivity="public")
    final_context = base_clean.sanitized_context
    has_sensitive = bool(
        state.get("contains_sensitive_data")
        or base_clean.contains_sensitive_data
        or bool(redacted_entities)
    )

    redaction_log = list(state.get("redaction_log") or [])
    for entry in base_clean.redaction_log:
        tagged = f"AegisAgent · {entry}"
        if tagged not in redaction_log:
            redaction_log.append(tagged)
    if redacted_entities:
        agent_entry = f"AegisAgent · entities_redacted: {len(redacted_entities)}"
        if agent_entry not in redaction_log:
            redaction_log.append(agent_entry)

    next_state: SecurityState = {
        **state,
        "sanitized_context": final_context,
        "contains_sensitive_data": has_sensitive,
        "redaction_log": redaction_log,
    }

    if redacted_entities:
        finding = make_finding(
            agent="aegis_agent",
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
        next_state = {
            **next_state,
            "findings": [*list(state.get("findings") or []), finding],
        }

    return set_artifact(
        next_state,
        "aegis_agent",
        {
            "mode": "smart",
            "llm_enabled": runtime.llm is not None,
            "candidates_evaluated": len(candidates),
            "redacted_entities": redacted_entities,
            "preserved_entities": preserved_entities,
        },
    )
