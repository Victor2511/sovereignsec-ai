"""Recupera y valida los extractos españoles CC BY 4.0 de la fase 24."""

import argparse
from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
from io import BytesIO
import json
import re
from urllib.request import urlopen

from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.training.dataset import Example
from src.runtime.profile_manager import PROJECT_ROOT

MANIFEST = PROJECT_ROOT / "data/manifests/phase24.json"
RAW = PROJECT_ROOT / "outputs/phase24/sources"
ORIGINS = {
    "github": ("https://docs.github.com/es/", "train"),
    "ine": ("https://www.ine.es/dyngs/Prensa/", "train"),
    "argentina": ("https://www.argentina.gob.ar/", "external"),
}


class Paragraphs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.main = False
        self.current = None
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag == "main":
            self.main = True
        if self.main and tag == "p":
            self.current = []

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag == "main":
            self.main = False
        if tag == "p" and self.current is not None:
            value = " ".join("".join(self.current).split())
            if len(value) > 44:
                self.parts.append(value)
            self.current = None


def extract(data, record):
    if record["url"].endswith(".pdf"):
        from pypdf import PdfReader

        if sha256(data).hexdigest() != record["raw_sha256"]:
            raise ValueError("PDF distinto del revisado.")
        pages = PdfReader(BytesIO(data)).pages[:2]
        body = " ".join(" ".join(p.extract_text() for p in pages).split())
        if record["label"] == "contrato":
            body = "Este Aplicativo" + body.split(" 1 Este Aplicativo", 1)[1]
        else:
            body = body.split(" ALCANCE", 1)[1]
    else:
        parser = Paragraphs()
        parser.feed(data.decode("utf8"))
        body = " ".join(parser.parts)
    text = " ".join(body.split()[:160])
    if not text or sha256(text.encode()).hexdigest() != record["sha256"]:
        raise ValueError(f"Extracto distinto del revisado para {record['id']}.")
    return text


def validate(manifest):
    if manifest["license"] != "https://creativecommons.org/licenses/by/4.0/":
        raise ValueError("Licencia inesperada.")
    docs = manifest["documents"]
    for key in ("id", "url", "sha256", "raw_sha256"):
        if len({d[key] for d in docs}) != len(docs):
            raise ValueError(f"Duplicado en {key}.")
    for d in docs:
        prefix, split = ORIGINS.get(d["source"], ("", None))
        if (not prefix or not d["url"].startswith(prefix) or d["split"] != split
                or not re.fullmatch("[a-z0-9_]+", d["id"])):
            raise ValueError("Procedencia o partición inválida.")
    counts = Counter((d["split"], d["label"]) for d in docs)
    expected = {(split, label): n for split, n in (("train", 6), ("external", 3)) for label in LABELS}
    if counts != expected:
        raise ValueError("Muestra desequilibrada o incompleta.")


def load_real(download=False):
    manifest = json.loads(MANIFEST.read_bytes())
    validate(manifest)
    result = {"train": [], "external": []}
    for doc in manifest["documents"]:
        path = RAW / (doc["id"] + ".raw")
        if download and not path.exists():
            with urlopen(doc["url"], timeout=45) as response:
                if not response.url.startswith(ORIGINS[doc["source"]][0]):
                    raise ValueError("Redirección a otra fuente.")
                data = response.read(3_000_000)
            extract(data, doc)
            RAW.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
        text = extract(path.read_bytes(), doc)
        result[doc["split"]].append(Example(doc["id"], doc["url"], doc["label"], text))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    print({k: len(v) for k, v in load_real(parser.parse_args().download).items()})
