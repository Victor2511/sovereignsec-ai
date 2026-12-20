"""Comparación local y reproducible sobre el catálogo del MVP, sin proveedor LLM."""

from hashlib import sha256
import json
from pathlib import Path
from statistics import fmean
from tempfile import TemporaryDirectory

from src.intelligence.rag import build_prompt, retrieve_controls
from src.memory.chroma_store import ChromaStore, _BASELINE_CONTROLS
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import load_profile

DATA = Path(__file__).resolve().parents[1] / "data/datasets/rag_v1.json"


def metrics(rows):
    positive = [row for row in rows if row["expected"]]
    negative = [row for row in rows if not row["expected"]]
    ranks, recall, precision, visible = [], [], [], []
    for row in positive:
        target = set(row["expected"])
        hits = target.intersection(row["returned"])
        rank = next((i for i, code in enumerate(row["returned"], 1) if code in target), None)
        ranks.append(1 / rank if rank else 0)
        recall.append(len(hits) / len(target))
        precision.append(len(hits) / max(1, len(row["returned"])))
        visible.append(len(target.intersection(row["visible"])) / len(target))
    result = {}
    if positive:
        result["false_abstention"] = fmean(not row["returned"] for row in positive)
        result.update(top1=ranks.count(1) / len(ranks), mrr=fmean(ranks), recall=fmean(recall),
                      precision=fmean(precision), prompt_recall=fmean(visible))
    if negative:
        result["abstention"] = fmean(not row["returned"] for row in negative)
    return {key: round(value, 4) for key, value in result.items()}


def evaluate(store, profile, cases):
    aegis = AegisDoc()
    rows = []
    for case in cases:
        query = case["query"]
        controls = retrieve_controls(store, query, aegisdoc=aegis, top_k=profile.rag_top_k)
        prompt = build_prompt(query=query, sanitized_scope="Evaluación", findings=[], controls=controls,
                              analyst_guidance="", sanitize=lambda text: text,
                              input_budget=profile.max_context_tokens // 2)
        codes = [doc.split(" | ", 1)[0].split()[-1] for doc in controls]
        visible = [code for code, doc in zip(codes, controls) if doc.splitlines()[0] in prompt]
        rows.append({**case, "returned": codes, "visible": visible})
    return {
        "k": profile.rag_top_k, "metrics": metrics(rows),
        "development": metrics([r for r in rows if r["kind"] != "reto"]),
        "challenge": metrics([r for r in rows if r["kind"] == "reto"]),
        "by_kind": {kind: metrics([r for r in rows if r["kind"] == kind])
                    for kind in sorted({case["kind"] for case in cases} - {"reto"})},
        "rows": rows,
    }


def benchmark():
    data = DATA.read_bytes()
    cases = json.loads(data)
    codes = {row[1] for row in _BASELINE_CONTROLS}
    if len({case["query"] for case in cases}) != len(cases) or any(
        set(case["expected"]) - codes for case in cases
    ):
        raise ValueError("Consulta repetida o referencia ajena al catálogo.")
    report = {
        "dataset_sha256": sha256(data.replace(b"\r\n", b"\n")).hexdigest(),
        "catalog_sha256": sha256(json.dumps(_BASELINE_CONTROLS).encode()).hexdigest(),
        "controls": len(codes), "queries": len(cases),
    }
    for name in ("lite", "full"):
        profile = load_profile(name, environ={})
        report[name] = {}
        with TemporaryDirectory() as folder:
            for mode in ("legacy", "hybrid"):
                store = ChromaStore(folder, profile=profile, rag_mode=mode)
                try:
                    if mode == "legacy":
                        store.seed_baseline_controls()
                    report[name][mode] = evaluate(store, profile, cases)
                finally:
                    store._client.close()
    return report


if __name__ == "__main__":
    print(json.dumps(benchmark(), ensure_ascii=False, indent=2))
