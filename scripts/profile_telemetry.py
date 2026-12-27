from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.intelligence.slm.config import load_slm_config
from src.intelligence.slm.llama_backend import LlamaCppHTTPAdapter
from src.intelligence.slm.schemas import EvidenceRef, SLMArtifactManifest, SLMRequest
from src.intelligence.telemetry import TelemetryTracer


def main() -> None:
    parser = argparse.ArgumentParser(description="Perfilado de latencia por etapa para SLM local.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8089")
    parser.add_argument("--manifest", default="models/slm/manifest.json")
    parser.add_argument("--profile", default=None, choices=["full", "lite"])
    parser.add_argument("--runs", type=int, default=12)
    parser.add_argument("--out", default="data/evals/slm_benchmark/telemetry_phase6.jsonl")
    args = parser.parse_args()

    manifest = SLMArtifactManifest.model_validate_json(
        Path(args.manifest).read_text(encoding="utf-8")
    )
    config = load_slm_config(profile=args.profile)
    adapter = LlamaCppHTTPAdapter(base_url=args.base_url, timeout_s=120.0)
    tracer = TelemetryTracer(output_jsonl=Path(args.out))

    sample_refs = [EvidenceRef(source="rag", locator="rag_ctrl:AC-2")]

    for i in range(args.runs):
        req = SLMRequest(
            task="rag_grounding_eval",
            query=f"Control AC-2 #{i}",
            sanitized_context="Controles normativos recuperados: AC-2.",
            evidence_refs=sample_refs,
            allow_flag_generation=False,
        )
        with tracer.trace_run(
            model_id=manifest.model_id,
            task=req.task,
            backend="llama_cpp_http",
        ) as ev:
            with tracer.stage(ev, "prompt_serialize", context_len=len(req.sanitized_context)):
                ev.prompt_chars = len(req.sanitized_context)
            with tracer.stage(ev, "llm_generate"):
                result = adapter.generate(manifest=manifest, request=req, config=config)
            with tracer.stage(ev, "schema_validate"):
                raw = result.get("raw_json")
                parsed = json.loads(raw) if isinstance(raw, str) else result
                ev.abstained = bool(parsed.get("abstained", False))
                ev.schema_valid = isinstance(parsed.get("observed_facts"), list)
                ev.tokens_generated = int(result.get("tokens_generated") or 0)

    print(json.dumps(tracer.summarize_bottlenecks(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
