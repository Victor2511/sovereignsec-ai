"""Compara cuatro rutas de controles sobre el mismo catálogo aislado, sin llamadas a LLM."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from scripts.evaluate_rag import DATA, evaluate, metrics
from src.intelligence.embeddings.e5 import SPEC
from src.intelligence.rag.ranking import MAX_GAP, MIN_CONTRAST, MIN_COSINE
from src.memory.chroma_store import ChromaStore, _BASELINE_CONTROLS
from src.memory.e5_index import COLLECTION
from src.runtime.profile_manager import PROJECT_ROOT, load_profile

OUTPUT = PROJECT_ROOT / "outputs/phase26"
ENGLISH = DATA.with_name("rag_en_v1.json")
MODES = ("legacy", "hybrid", "e5", "e5_hybrid")


def benchmark(folder: Path, model_dir: Path):
    original = json.loads(DATA.read_bytes())
    english = json.loads(ENGLISH.read_bytes())
    cases = original + english
    codes = {row[1] for row in _BASELINE_CONTROLS}
    if len({row["query"] for row in cases}) != len(cases) or any(set(row["expected"]) - codes for row in cases):
        raise ValueError("Consultas duplicadas o códigos desconocidos.")
    report = {
        "revision": SPEC["revision"], "index": COLLECTION, "controls": len(codes),
        "threshold": MIN_COSINE, "gap": MAX_GAP, "contrast": MIN_CONTRAST,
        "catalog_sha256": sha256(json.dumps(_BASELINE_CONTROLS).encode()).hexdigest(),
        "datasets": {f.name: sha256(f.read_text(encoding="utf8").encode()).hexdigest() for f in (DATA, ENGLISH)},
    }
    times = {}
    for name in ("lite", "full"):
        profile = load_profile(name, environ={})
        report[name] = {}
        times[name] = {}
        for mode in MODES:
            store = ChromaStore(folder, profile=profile, rag_mode=mode, e5_dir=model_dir)
            try:
                if mode == "legacy":
                    store.seed_baseline_controls()
                # Calentar fuera del cronómetro, incluida la creación o reapertura del índice.
                store.query_context_controls(original[0]["query"])
                start = perf_counter()
                result = evaluate(store, profile, original)
                extra = evaluate(store, profile, english)
                times[name][mode] = (perf_counter() - start) * 1000 / len(cases)
                if mode.startswith("e5") and store.e5_status != "ready":
                    raise RuntimeError("Evaluación incompleta. E5 está usando el respaldo léxico.")
                result["english"] = metrics(extra["rows"])
                result["english_rows"] = extra["rows"]
                result.pop("by_kind")
                report[name][mode] = result
            finally:
                store._client.close()
    return report, times


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="Recuperar solo los archivos E5 ausentes.")
    parser.add_argument("--keep-index", action="store_true", help="Usar outputs/phase26/chroma para el piloto.")
    args = parser.parse_args()
    model_dir = PROJECT_ROOT / "outputs/phase25/model"
    if args.download:
        from scripts.evaluate_phase25 import assets

        model_dir = assets(SPEC, True)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as temp:
        result, times = benchmark(OUTPUT / "chroma" if args.keep_index else Path(temp), model_dir)
    for filename, obj in (("metrics", result), ("mean_ms", times)):
        (OUTPUT / f"{filename}.json").write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
                                                 encoding="utf8")
    for mode in MODES:
        print(mode, result["full"][mode]["metrics"])
