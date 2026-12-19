"""Construye corpus locales, sin modificar índices ni entrenar modelos."""

from collections import Counter, defaultdict
from dataclasses import asdict
from hashlib import sha256
import json
import re
import xml.etree.ElementTree as ET

from scripts.verify_sources import MANIFEST, RAW, ROOT, verify
from src.intelligence.deep_learning.training.dataset import encode, load_v2, load_v3
from src.privacy.aegisdoc import AegisDoc

DATA = ROOT / "data/datasets"
TYPES = {
    "politica": {"Privacy Policy", "Dispute Resolution Policy"},
    "contrato": {"Employment Contract", "Customer Agreement", "Shareholder Agreement", "Loan Agreement",
                 "Mortgage Contract", "Real Estate Loan Agreement", "Supply Chain Management Agreement",
                 "Pension Plan Agreement"},
    "informe": {"Audit Report", "Annual Report", "Financial Regulatory Compliance Report",
                "Cryptocurrency Transaction Report"},
}
# Filas de entrenamiento (base cero) revisadas por contener instrucciones secuenciales.
GUIDES = {1100, 1792, 3505, 4047}


def digest(text):
    return sha256(text.encode()).hexdigest()


def normalize(text):
    return " ".join(text.casefold().split())


def redact(text, spans, guard):
    parts = []
    cursor = 0
    if not spans:
        raise ValueError("Faltan anotaciones.")
    for span in sorted(spans, key=lambda item: item["start"]):
        start, end = span["start"], span["end"]
        if not 0 <= start < end <= len(text):
            raise ValueError("Intervalo inválido.")
        if start >= cursor:
            parts.extend([text[cursor:start], " [DATO] "])
        cursor = max(cursor, end)
    parts.append(text[cursor:])
    clean = guard.sanitize(" ".join("".join(parts).split()), sensitivity="internal").sanitized_context
    return clean.strip()


def partition(group):
    bucket = int(digest(group)[:8], 16) % 10
    return {0: "validation", 1: "calibration"}.get(bucket, "train")


def candidates(row, split, index, guard):
    kind = row["document_type"]
    label = next((k for k, types in TYPES.items() if kind in types), None)
    if kind == "Regulatory Compliance Guide" and split == "train" and index in GUIDES:
        label = "procedimiento"
    if not label:
        return None
    text = redact(row["generated_text"], json.loads(row["pii_spans"]), guard)
    group = "g-" + digest(normalize(kind + "|" + row["expanded_type"]))
    return dict(id=f"gretel-{split}-{index}", group=group, label=label, text=text,
                source="gretel", document_type=kind)


def shingles(text):
    words = re.findall(r"\w+", re.sub(r"\d+", "0", normalize(text)))
    return set(zip(words, words[1:], words[2:]))


class Similarity:
    """Índice invertido para Jaccard sobre trigramas de palabras."""

    def __init__(self):
        self.index = defaultdict(list)
        self.sizes = []

    def duplicate(self, text):
        keys = shingles(text)
        if not keys:
            return True
        shared = Counter(i for key in keys for i in self.index[key])
        if any(count / (len(keys) + self.sizes[i] - count) >= .70 for i, count in shared.items()):
            return True
        for key in keys:
            self.index[key].append(len(self.sizes))
        self.sizes.append(len(keys))
        return False


def documents():
    import pyarrow.parquet as pq

    rows = defaultdict(list)
    counts = Counter()
    guard = AegisDoc()
    seen = Similarity()
    reserved = set()
    for split in ("test", "train"):
        table = pq.read_table(RAW / f"{split}.parquet", columns=[
            "document_type", "expanded_type", "generated_text", "pii_spans",
        ])
        for index, row in enumerate(table.to_pylist()):
            if not json.loads(row["pii_spans"]):
                counts["no_spans"] += 1
                continue
            item = candidates(row, split, index, guard)
            if not item:
                counts["unmapped"] += 1
                continue
            group = item["group"]
            if split == "test":
                reserved.add(group)
            elif group in reserved:
                counts["reserved_group"] += 1
                continue
            if seen.duplicate(item["text"]):
                counts["similar"] += 1
                continue
            target = "test" if split == "test" else partition(group)
            rows[target].append(item)
            counts["accepted_" + split] += 1
    for i, text in enumerate(json.loads((DATA / "procedimientos_v3.json").read_text(encoding="utf8"))):
        key = f"manual-test-{i}"
        rows["test"].append(dict(id=key, group=key, source="manual", label="procedimiento", text=text))
    for split, previous in load_v2(DATA).items():
        target = "regression" if split in ("regression", "test") else split
        for item in previous:
            rows[target].append(dict(**asdict(item), source=item.id[:2]))
    return rows, counts


def articles(record):
    path = RAW / record["file"]
    root = ET.parse(path)
    current = None
    for node in root.findall(".//texto/p"):
        text = " ".join("".join(node.itertext()).split())
        kind = node.get("class", "")
        if kind == "articulo":
            if current and current["paragraphs"]:
                yield current
            match = re.match(r"Artículo (\d+)\.", text)
            current = None
            if match:
                current = dict(id=f"{path.stem}-{match[1]}", title=text, url=record["url"],
                               updated=record["updated"], published=record["published"],
                               attribution="Basado en datos de la Agencia Estatal Boletín Oficial del Estado",
                               publisher="https://www.boe.es/", historical=True, paragraphs=[])
        elif current and text and kind.startswith(("parrafo", "sangrado")):
            current["paragraphs"].append(text)
    if current and current["paragraphs"]:
        yield current


def build():
    verify()
    rows, counts = documents()
    folder = DATA / "documental_v3"
    folder.mkdir(exist_ok=True)
    records = json.loads(MANIFEST.read_bytes())["files"]
    rows["rag_boe"] = [article for r in records if r["file"].endswith(".xml") for article in articles(r)]
    report = dict(version=3, source_manifest=sha256(MANIFEST.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
                  gretel=counts, files={})
    for split, items in rows.items():
        data = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in items).encode()
        (folder / f"{split}.jsonl").write_bytes(data)
        info = dict(size=len(items), sha256=sha256(data).hexdigest())
        if split != "rag_boe":
            info.update(labels=Counter(r["label"] for r in items), sources=Counter(r["source"] for r in items),
                        groups=len({r["group"] for r in items}))
        else:
            info["articles"] = Counter(r["id"].rsplit("-", 1)[0] for r in items)
        report["files"][split] = info
    report_data = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    (folder / "manifest.json").write_bytes(report_data.encode())
    vectors = set()
    for samples in load_v3(folder).values():
        features, _ = encode(samples)
        for vector in features:
            if not vector.any() or vector.tobytes() in vectors:
                raise ValueError("Vector vacío o repetido.")
            vectors.add(vector.tobytes())
    if len(set(a["id"] for a in rows["rag_boe"])) != 618:
        raise ValueError("Inventario BOE inesperado.")
    print(report_data)


if __name__ == "__main__":
    build()
