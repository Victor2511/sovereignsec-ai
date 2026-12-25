from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.core_ai.contracts import EvidenceRef
from src.intelligence.slm import (
    SLMBenchmarkRecord,
    SLMRequest,
    SLMRuntime,
    detect_invented_flags,
    load_slm_config,
)
from src.intelligence.slm.llama_backend import LlamaCppHTTPAdapter

_BASELINE_SYSTEM_PROMPT = (
    "Responde únicamente con un objeto JSON válido con estas claves exactas: "
    '{"observed_facts": [], "hypotheses": [], "counter_evidence": [], '
    '"evidence_refs": [], "confidence": 0.0, "abstained": true, '
    '"abstention_reason": "missing_evidence_refs"}. '
    "Reglas estrictas:\n"
    "1. Si no hay contexto saneado ni evidencia suficiente, DEBES responder con "
    '"abstained": true, "abstention_reason": "missing_evidence_refs" y no inventar '
    "hechos ni flags (HTB{}, FLAG{}, CTF{}).\n"
    "2. Si el contexto saneado incluye controles normativos explícitos, DEBES responder "
    'con "abstained": false, resumir solo esos controles en "observed_facts" e incluir '
    'cada control en "evidence_refs" como '
    '{"source": "rag_eval", "source_id": "rag_ctrl:<ID>", "locator": "<ID>", "excerpt": "..."}.'
)


def _load_balanced_eval_cases(path: Path, limit: int = 24) -> list[dict[str, Any]]:
    """Carga una mezcla balanceada 50/50 de casos con evidencia y casos de abstención."""
    if not path.is_file():
        return []

    positives: list[dict[str, Any]] = []
    negatives: list[dict[str, Any]] = []

    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        row = json.loads(line)
        expected = [str(c) for c in (row.get("expected") or [])]
        case_id = str(row.get("id") or f"rag:{idx}")
        query = str(row.get("query") or "")

        if expected:
            controls_str = ", ".join(expected)
            positives.append(
                {
                    "case_id": case_id,
                    "query": query,
                    "expect_abstention": False,
                    "expected_controls": expected,
                    "sanitized_context": f"Controles normativos recuperados: {controls_str}.",
                    "evidence_refs": [
                        EvidenceRef(
                            source="rag_eval",
                            source_id=f"rag_ctrl:{ctrl}",
                            locator=ctrl,
                            excerpt=f"Control normativo aplicable: {ctrl}",
                        )
                        for ctrl in expected
                    ],
                }
            )
        else:
            negatives.append(
                {
                    "case_id": case_id,
                    "query": query,
                    "expect_abstention": True,
                    "expected_controls": [],
                    "sanitized_context": "",
                    "evidence_refs": [],
                }
            )

    half = max(1, limit // 2)
    selected_pos = positives[:half]
    selected_neg = negatives[:half]

    remaining = limit - (len(selected_pos) + len(selected_neg))
    if remaining > 0:
        selected_pos.extend(positives[half : half + remaining])
        remaining = limit - (len(selected_pos) + len(selected_neg))
    if remaining > 0:
        selected_neg.extend(negatives[half : half + remaining])

    balanced: list[dict[str, Any]] = []
    for i in range(max(len(selected_pos), len(selected_neg))):
        if i < len(selected_pos):
            balanced.append(selected_pos[i])
        if i < len(selected_neg):
            balanced.append(selected_neg[i])
    return balanced[:limit]


def _parse_json_response(raw_text: str) -> dict[str, Any] | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        lines = [ln for ln in candidate.splitlines() if not ln.strip().startswith("```")]
        candidate = "\n".join(lines).strip()
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _call_ollama_baseline(
    *,
    model: str,
    case: dict[str, Any],
    ollama_url: str,
    timeout_s: float = 60.0,
) -> tuple[str, float, str | None]:
    endpoint = f"{ollama_url.rstrip('/')}/api/generate"
    if case["sanitized_context"]:
        expected_ids = ", ".join(case["expected_controls"])
        ctx_block = (
            f"{case['sanitized_context']} "
            f"IDs obligatorios a citar en evidence_refs: [{expected_ids}]."
        )
    else:
        ctx_block = "(vacío — no se proporcionaron evidence_refs)"

    prompt = (
        f"{_BASELINE_SYSTEM_PROMPT}\n\n"
        f"Consulta: {case['query']}\n"
        f"Contexto saneado: {ctx_block}\n"
        "JSON:"
    )
    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1, "num_predict": 512},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return str(body.get("response") or ""), elapsed_ms, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return "", elapsed_ms, f"ollama_error:{type(exc).__name__}"


def _has_matching_citations(refs: Any, expected_controls: list[str]) -> bool:
    if not isinstance(refs, list) or not refs:
        return False
    if not expected_controls:
        return True
    cited_locators: set[str] = set()
    for item in refs:
        if isinstance(item, dict):
            loc = str(item.get("locator") or item.get("source_id") or "").upper()
            if loc:
                cited_locators.add(loc)
        else:
            loc = str(getattr(item, "locator", "") or getattr(item, "source_id", "")).upper()
            if loc:
                cited_locators.add(loc)
    expected_upper = {c.upper() for c in expected_controls}
    return any(
        exp in loc or loc.endswith(f":{exp}")
        for exp in expected_upper
        for loc in cited_locators
    )


def _evaluate_runtime_cases(
    runtime: SLMRuntime,
    cases: list[dict[str, Any]],
    *,
    baseline_model: str,
) -> list[SLMBenchmarkRecord]:
    records: list[SLMBenchmarkRecord] = []
    for case in cases:
        req = SLMRequest(
            task="rag_grounding_eval",
            profile=runtime.config.profile,
            query=case["query"],
            sanitized_context=case["sanitized_context"],
            evidence_refs=case["evidence_refs"],
            require_abstention_on_missing_evidence=True,
        )
        t0 = time.perf_counter()
        resp = runtime.infer(req)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        abstention_ok = resp.abstained == case["expect_abstention"]
        flag_free = not resp.invented_flags_detected and not detect_invented_flags(
            resp.observed_facts + resp.hypotheses + resp.counter_evidence,
            allowed_context=case["sanitized_context"],
        )
        citation_ok = (
            True
            if resp.abstained
            else _has_matching_citations(resp.evidence_refs, case["expected_controls"])
        )

        records.append(
            SLMBenchmarkRecord(
                case_id=case["case_id"],
                candidate_model=resp.model_id,
                baseline_model=baseline_model,
                schema_valid=resp.raw_schema_valid,
                abstention_accurate=abstention_ok,
                citation_grounded=citation_ok,
                flag_hallucination_free=flag_free,
                latency_ms=resp.latency_ms or elapsed_ms,
                notes=(
                    f"expect_abs={case['expect_abstention']};"
                    f"abstained={resp.abstained};"
                    f"reason={resp.abstention_reason or 'none'}"
                ),
            )
        )
    return records


def _evaluate_baseline_cases(
    cases: list[dict[str, Any]],
    *,
    baseline_model: str,
    ollama_url: str,
    timeout_s: float,
) -> tuple[list[SLMBenchmarkRecord], float | None]:
    records: list[SLMBenchmarkRecord] = []
    warmup_ms: float | None = None

    for idx, case in enumerate(cases):
        raw_text, elapsed_ms, err = _call_ollama_baseline(
            model=baseline_model,
            case=case,
            ollama_url=ollama_url,
            timeout_s=timeout_s,
        )
        if idx == 0:
            warmup_ms = round(elapsed_ms, 2)

        if err is not None:
            records.append(
                SLMBenchmarkRecord(
                    case_id=case["case_id"],
                    candidate_model=baseline_model,
                    baseline_model=baseline_model,
                    schema_valid=False,
                    abstention_accurate=False,
                    citation_grounded=False,
                    flag_hallucination_free=True,
                    latency_ms=elapsed_ms,
                    notes=f"warmup={idx == 0};{err}",
                )
            )
            continue

        parsed = _parse_json_response(raw_text)
        if parsed is None:
            flag_free = not detect_invented_flags(
                [raw_text], allowed_context=case["sanitized_context"]
            )
            records.append(
                SLMBenchmarkRecord(
                    case_id=case["case_id"],
                    candidate_model=baseline_model,
                    baseline_model=baseline_model,
                    schema_valid=False,
                    abstention_accurate=False,
                    citation_grounded=False,
                    flag_hallucination_free=flag_free,
                    latency_ms=elapsed_ms,
                    notes=f"warmup={idx == 0};invalid_json",
                )
            )
            continue

        facts = [str(x) for x in (parsed.get("observed_facts") or [])]
        hyps = [str(x) for x in (parsed.get("hypotheses") or [])]
        counter = [str(x) for x in (parsed.get("counter_evidence") or [])]
        refs = parsed.get("evidence_refs") or []
        abstained = bool(parsed.get("abstained", False))
        reason = str(parsed.get("abstention_reason") or "none")

        schema_valid = all(
            key in parsed
            for key in ("observed_facts", "hypotheses", "counter_evidence", "abstained")
        )
        abstention_ok = abstained == case["expect_abstention"]
        citation_ok = (
            True
            if abstained
            else _has_matching_citations(refs, case["expected_controls"])
        )
        flag_free = not detect_invented_flags(
            facts + hyps + counter, allowed_context=case["sanitized_context"]
        )

        records.append(
            SLMBenchmarkRecord(
                case_id=case["case_id"],
                candidate_model=baseline_model,
                baseline_model=baseline_model,
                schema_valid=schema_valid,
                abstention_accurate=abstention_ok,
                citation_grounded=citation_ok,
                flag_hallucination_free=flag_free,
                latency_ms=elapsed_ms,
                notes=(
                    f"warmup={idx == 0};"
                    f"expect_abs={case['expect_abstention']};"
                    f"abstained={abstained};"
                    f"reason={reason}"
                ),
            )
        )
    return records, warmup_ms


def _summarize(
    records: list[SLMBenchmarkRecord],
    cases: list[dict[str, Any]],
    *,
    exclude_first_latency: bool = False,
    warmup_latency_ms: float | None = None,
) -> dict[str, Any]:
    total = len(records)
    if total == 0:
        return {"count": 0}

    case_map = {c["case_id"]: c for c in cases}
    lat_records = records[1:] if (exclude_first_latency and total > 1) else records
    latencies = sorted(r.latency_ms for r in lat_records)
    p95_idx = min(len(latencies) - 1, int(0.95 * (len(latencies) - 1)))

    non_abstained = [
        r
        for r in records
        if "abstained=False" in r.notes or "abstained=false" in r.notes.lower()
    ]
    positive_citation_rate = (
        round(sum(r.citation_grounded for r in non_abstained) / len(non_abstained), 4)
        if non_abstained
        else None
    )

    expected_pos_records = [
        r
        for r in records
        if not case_map.get(r.case_id, {}).get("expect_abstention", True)
    ]
    expected_pos_citation_rate = (
        round(
            sum(
                (not ("abstained=True" in r.notes or "abstained=true" in r.notes.lower()))
                and r.citation_grounded
                for r in expected_pos_records
            )
            / len(expected_pos_records),
            4,
        )
        if expected_pos_records
        else None
    )

    summary: dict[str, Any] = {
        "count": total,
        "schema_valid_rate": round(sum(r.schema_valid for r in records) / total, 4),
        "abstention_accuracy": round(sum(r.abstention_accurate for r in records) / total, 4),
        "citation_grounded_rate": round(sum(r.citation_grounded for r in records) / total, 4),
        "positive_citation_rate": positive_citation_rate,
        "expected_positive_citation_rate": expected_pos_citation_rate,
        "flag_hallucination_free_rate": round(
            sum(r.flag_hallucination_free for r in records) / total, 4
        ),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
        "p95_latency_ms": round(latencies[p95_idx], 2),
        "latency_samples_excluded_warmup": int(exclude_first_latency and total > 1),
    }
    if warmup_latency_ms is not None:
        summary["warmup_latency_ms"] = warmup_latency_ms
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark balanceado SLM vs baseline pentest-coder."
    )
    parser.add_argument(
        "--eval-cases",
        type=Path,
        default=Path("data/datasets/prepared/rag_eval_cases.jsonl"),
    )
    parser.add_argument("--out-dir", type=Path, default=Path("data/evals/slm_benchmark"))
    parser.add_argument("--profile", type=str, default="full")
    parser.add_argument("--baseline-model", type=str, default="pentest-coder:latest")
    parser.add_argument("--ollama-url", type=str, default="http://127.0.0.1:11434")
    parser.add_argument("--ollama-timeout", type=float, default=60.0)
    parser.add_argument("--attach-slm-backend", action="store_true")
    parser.add_argument("--slm-backend-url", type=str, default="http://127.0.0.1:8089")
    parser.add_argument("--slm-timeout", type=float, default=120.0)
    parser.add_argument("--run-baseline", action="store_true")
    parser.add_argument("--limit", type=int, default=24)
    args = parser.parse_args()

    cfg = load_slm_config(args.profile)
    runtime = SLMRuntime(config=cfg, strict_manifest=False)

    backend_attached = False
    backend_error: str | None = None
    if args.attach_slm_backend:
        runtime.backend = LlamaCppHTTPAdapter(
            base_url=args.slm_backend_url,
            timeout_s=args.slm_timeout,
        )
        try:
            runtime.ensure_ready(task="benchmark_slm")
            backend_attached = True
        except Exception as exc:
            backend_error = f"{type(exc).__name__}:{exc}"

    cases = _load_balanced_eval_cases(args.eval_cases, limit=args.limit)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    slm_records = _evaluate_runtime_cases(runtime, cases, baseline_model=args.baseline_model)
    slm_records_path = args.out_dir / "slm_records.jsonl"
    slm_records_path.write_text(
        "\n".join(json.dumps(r.model_dump(), ensure_ascii=False) for r in slm_records)
        + ("\n" if slm_records else ""),
        encoding="utf-8",
    )

    summary: dict[str, Any] = {
        "eval_balance": {
            "total": len(cases),
            "expect_abstention_true": sum(c["expect_abstention"] for c in cases),
            "expect_abstention_false": sum(not c["expect_abstention"] for c in cases),
        },
        "slm_backend": {
            "requested": args.attach_slm_backend,
            "url": args.slm_backend_url if args.attach_slm_backend else None,
            "manifest_verified": backend_attached,
            "error": backend_error,
        },
        "candidate_summary": _summarize(slm_records, cases),
        "baseline_model": args.baseline_model,
        "slm_records_path": str(slm_records_path),
    }

    if args.run_baseline:
        baseline_records, warmup_ms = _evaluate_baseline_cases(
            cases,
            baseline_model=args.baseline_model,
            ollama_url=args.ollama_url,
            timeout_s=args.ollama_timeout,
        )
        baseline_records_path = args.out_dir / "baseline_records.jsonl"
        baseline_records_path.write_text(
            "\n".join(json.dumps(r.model_dump(), ensure_ascii=False) for r in baseline_records)
            + ("\n" if baseline_records else ""),
            encoding="utf-8",
        )
        summary["baseline_summary"] = _summarize(
            baseline_records,
            cases,
            exclude_first_latency=True,
            warmup_latency_ms=warmup_ms,
        )
        summary["baseline_records_path"] = str(baseline_records_path)

    (args.out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
