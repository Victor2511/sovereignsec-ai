"""Comparación local de representaciones con extractores congelados y una misma regla de decisión."""

import argparse
from hashlib import sha256
import json
from time import perf_counter

import numpy as np

from scripts.corpus_phase25 import MANIFEST, ROOT, fetch, load
from scripts.train_document import write_json
from src.intelligence.deep_learning.architectures.document_classifier import DocumentMLP, LABELS
from src.intelligence.deep_learning.evaluation.metrics import centroid_predictions, metrics
from src.intelligence.embeddings import embed
from src.privacy.aegisdoc import AegisDoc
from src.runtime.profile_manager import PROJECT_ROOT

MODELS = {
    "e5": {
        "repo": "intfloat/multilingual-e5-small", "folder": "model", "license": "MIT",
        "revision": "614241f622f53c4eeff9890bdc4f31cfecc418b3", "prefix": "query: ",
        "model.onnx": "dd476dd0c2514e9b9be83aeb3853fac0763e0bdf4a71645407587d77c48a2d88",
        "tokenizer.json": "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39",
    },
    "minilm": {
        "repo": "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        "folder": "mini", "license": "Apache-2.0",
        "revision": "e8f8c211226b894fcb81acc59f3b34ba3efd5f42", "prefix": "",
        "model.onnx": "783fea82d71a58179b830a4dbd2d58447e640609e98eedf9ffa12622d375a672",
        "tokenizer.json": "2c3387be76557bd40970cec13153b3bbf80407865484b209e655e5e4729076b8",
    },
}


def assets(spec, download):
    folder = ROOT / spec["folder"]
    base = f"https://huggingface.co/{spec['repo']}/resolve/{spec['revision']}/"
    for name in ("model.onnx", "tokenizer.json"):
        path = folder / name
        remote = "onnx/model_qint8_avx512_vnni.onnx" if name == "model.onnx" else name
        if name == "tokenizer.json" and spec["folder"] == "model":
            remote = "onnx/" + name
        missing = download and not path.exists()
        data = fetch(base + remote, 125_000_000) if missing else path.read_bytes()
        if sha256(data).hexdigest() != spec[name]:
            raise ValueError(f"Huella de modelo incorrecta: {path}")
        if missing:
            folder.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
    return folder


def normalize(x):
    norms = np.linalg.norm(x, axis=1, keepdims=True)
    if not np.all(np.isfinite(norms)) or np.any(norms == 0):
        raise ValueError("Representación inválida.")
    return x / norms


def encoder(folder, prefix):
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
    tokenizer.no_padding()
    tokenizer.no_truncation()
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    session = ort.InferenceSession(str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"])
    inputs = {item.name for item in session.get_inputs()}

    def encode(text):
        # Las ventanas nunca mezclan documentos. Cada una incluye sus tokens especiales.
        vectors = []
        words = text.split()
        for start in range(0, len(words), 64):
            part = prefix + " ".join(words[start:start + 64])
            tokens = tokenizer.encode(part)
            if len(tokens.ids) > 128:
                # Divide la ventana por palabras sin perder texto ni el prefijo E5.
                half = len(part[len(prefix):].split()) // 2
                if not half:
                    raise ValueError("Palabra demasiado larga.")
                vectors.append(encode(" ".join(words[start:start + half])))
                vectors.append(encode(" ".join(words[start + half:start + 64])))
                continue
            fields = dict(input_ids=tokens.ids, attention_mask=tokens.attention_mask,
                          token_type_ids=tokens.type_ids)
            feed = {k: np.asarray([fields[k]], dtype=np.int64) for k in inputs}
            hidden = session.run(None, feed)[0][0]
            vectors.append(hidden.mean(axis=0))
        return np.mean(vectors, axis=0)

    return encode


def compare(x, labels, n):
    train_x, held = x[:n], x[n:]
    return centroid_predictions((train_x, labels[:n]), held)


def save_corpus(splits, texts):
    """Guarda exactamente las entradas saneadas junto a su procedencia, fuera de Git."""
    folder = ROOT / "corpus"
    folder.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST.read_bytes())
    write_json(folder / "manifest.json", manifest)
    offset = 0
    for split, rows in splits.items():
        records = [dict(id=row.id, label=row.label, text=text)
                   for row, text in zip(rows, texts[offset:offset + len(rows)], strict=True)]
        offset += len(rows)
        (folder / f"{split}.jsonl").write_bytes(
            "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records).encode())


def evaluate(download=False):
    import onnxruntime
    import tokenizers

    splits = load(download)
    train = splits["train"]
    held = splits["spanish"] + splits["external"]
    guard = AegisDoc()
    texts = [guard.sanitize(r.text, sensitivity="internal").sanitized_context for r in train + held]
    if not all(texts) or len(set(texts)) != len(texts):
        raise ValueError("Colisión tras saneamiento.")
    save_corpus(splits, texts)
    y = np.array([LABELS.index(r.label) for r in train + held])
    n = len(train)
    results = dict(labels=LABELS, models=MODELS, activation_recommended=False,
                   manifest_sha256=sha256(MANIFEST.read_text(encoding="utf8").encode()).hexdigest(),
                   versions=dict(numpy=np.__version__, onnxruntime=onnxruntime.__version__,
                                 tokenizers=tokenizers.__version__),
                   sizes={k: len(v) for k, v in splits.items()}, spanish={}, external={})
    guesses = {}
    timings = {}
    for name in ("lexical", *MODELS):
        vectorize = embed if name == "lexical" else encoder(assets(MODELS[name], download), MODELS[name]["prefix"])
        vectors, times = [], []
        for text in texts:
            start = perf_counter()
            vectors.append(vectorize(text))
            times.append(1000 * (perf_counter() - start))
        x = normalize(np.asarray(vectors, dtype=np.float64))
        if np.unique(x, axis=0).shape[0] != len(texts):
            raise ValueError("Vectores duplicados.")
        timings[name] = dict(dim=x.shape[1], median_ms=float(np.median(times)), p95_ms=float(np.percentile(times, 95)))
        guesses[name] = compare(x, y, n)
        if name == "lexical":
            path = ROOT.parent / "phase24/pilot/models/exported/document-mixed-v3.npz"
            if path.exists():
                data = path.read_bytes()
                report = PROJECT_ROOT / "docs/evaluaciones/documental-v3-mixto.json"
                if sha256(data).hexdigest() != json.loads(report.read_bytes())["sha256"]:
                    raise ValueError("Pesos de fase 24 distintos del control.")
                model = DocumentMLP(data)
                guesses["mixed_v3"] = np.array([LABELS.index(model.predict(v)[0]) for v in vectors[n:]])
    cut = len(splits["spanish"])
    for name, pred in guesses.items():
        results["spanish"][name] = metrics(y[n:n + cut], pred[:cut])
        results["external"][name] = metrics(y[n + cut:], pred[cut:])
    results["decisions"] = [dict(id=r.id, actual=r.label, **{k: LABELS[v[i]] for k, v in guesses.items()})
                            for i, r in enumerate(held)]
    write_json(ROOT / "metrics.json", results)
    write_json(ROOT / "timings.json", timings)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    result = evaluate(parser.parse_args().download)
    for split in ("spanish", "external"):
        print(split, {k: round(v["macro_f1"], 4) for k, v in result[split].items()})
