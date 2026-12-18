"""Corpus documental sintético. Cada plantilla pertenece a una sola partición."""

from dataclasses import dataclass
import json
from pathlib import Path

import numpy as np

from src.intelligence.embeddings import embed
from src.privacy.aegisdoc import AegisDoc
from ..architectures.document_classifier import LABELS


@dataclass(frozen=True)
class Example:
    id: str
    group: str
    label: str
    text: str


def load_dataset(folder: Path) -> dict[str, list[Example]]:
    return _load([(folder, ("train", "validation", "test"), "")])


def load_v2(root: Path) -> dict[str, list[Example]]:
    """Amplía entrenamiento y validación. La prueba previa solo sirve de regresión."""
    return _load([
        (root / "documental_v1", ("train", "validation", "test"), "v1-"),
        (root / "documental_v2", ("train", "validation", "calibration", "test"), "v2-"),
    ])


def _load(sources) -> dict[str, list[Example]]:
    result = {}
    seen_texts, seen_templates, seen_topics = set(), set(), set()
    partitions = ((folder, split, prefix) for folder, names, prefix in sources for split in names)
    for folder, split, prefix in partitions:
        spec = json.loads((folder / f"{split}.json").read_text(encoding="utf-8"))
        topics, examples = spec["topics"], spec["examples"]
        if set(examples) != set(LABELS) or bool(topics) != (split in ("train", "validation")):
            raise ValueError("Partición incompleta.")
        for topic in topics:
            key = topic.strip().casefold()
            if not key or key in seen_topics:
                raise ValueError("Tema vacío o compartido entre particiones.")
            seen_topics.add(key)
        rows = []
        for label in LABELS:
            if not examples[label]:
                raise ValueError("Clase sin ejemplos.")
            for index, template in enumerate(examples[label], 1):
                key = " ".join(template.casefold().split())
                if not key or key in seen_templates or template.count("{tema}") != int(bool(topics)):
                    raise ValueError("Plantilla vacía, duplicada o incompatible.")
                seen_templates.add(key)
                group = f"{prefix}{split}-{label}-{index:02d}"
                for number, topic in enumerate(topics or [""], 1):
                    text = template.replace("{tema}", topic)
                    normalized = " ".join(text.casefold().split())
                    if normalized in seen_texts:
                        raise ValueError("Documento repetido.")
                    seen_texts.add(normalized)
                    rows.append(Example(f"{group}-{number:02d}", group, label, text))
        destination = "regression" if prefix == "v1-" and split == "test" else split
        result.setdefault(destination, []).extend(rows)
    return result


def encode(rows: list[Example]) -> tuple[np.ndarray, np.ndarray]:
    guard = AegisDoc()
    features = [embed(guard.sanitize(row.text, sensitivity="internal").sanitized_context) for row in rows]
    return np.asarray(features, dtype=np.float32), np.array([LABELS.index(row.label) for row in rows])
