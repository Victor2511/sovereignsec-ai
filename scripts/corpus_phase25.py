"""Corpus real bilingüe. Solo --download permite acceso a la red."""

import argparse
from collections import Counter
from hashlib import sha256
from html import unescape
import json
import re
from urllib.request import urlopen

from scripts.real_documents import Paragraphs, extract as previous_extract, RAW as PREVIOUS
from src.intelligence.deep_learning.architectures.document_classifier import LABELS
from src.intelligence.deep_learning.training.dataset import Example
from src.runtime.profile_manager import PROJECT_ROOT

ROOT = PROJECT_ROOT / "outputs/phase25"
MANIFEST = PROJECT_ROOT / "data/manifests/phase25.json"
HOSTS = {
    "github": "docs.github.com/es/", "argentina": "www.argentina.gob.ar/",
    "ine": "www.ine.es/dyngs/Prensa/", "govuk": "www.gov.uk/",
    "ons": "www.ons.gov.uk/", "commonpaper": "commonpaper.com/standards/",
}
SIZES = {"train": 28, "spanish": 8, "external": 14}


def excerpt(data, record):
    if record.get("legacy"):
        return previous_extract(data, record)
    html = data.decode("utf8")
    if record["source"] == "commonpaper" or record["id"] == "ac16499":
        # Las cláusulas de estos acuerdos están en listas, fuera de los párrafos.
        main = html.split("<main", 1)[1].split("</main>", 1)[0]
        clauses = main.split("<li>")[1:]
        text = unescape(re.sub("<[^>]+>", " ", " ".join(clauses)))
    else:
        parser = Paragraphs()
        parser.feed(html)
        text = " ".join(value for value in parser.parts
                        if not value.startswith("This is not the latest release."))
    return " ".join(text.split()[:160])


def validate(manifest):
    docs = manifest["documents"]
    for key in ("id", "url", "raw_sha256", "sha256"):
        if len({d[key] for d in docs}) != len(docs):
            raise ValueError(f"Duplicado en {key}.")
    expected = {(split, label): n for split, n in SIZES.items() for label in LABELS}
    if Counter((d["split"], d["label"]) for d in docs) != expected:
        raise ValueError("Particiones o clases incompletas.")
    previous = json.loads((PROJECT_ROOT / "data/manifests/phase24.json").read_bytes())
    old = {d["id"]: d["sha256"] for d in previous["documents"]}
    if {d["id"]: d["sha256"] for d in docs if d.get("legacy")} != old:
        raise ValueError("No coincide el corpus anterior.")
    for d in docs:
        source = d["source"]
        independent = source in ("govuk", "ons", "commonpaper")
        license_url = ("https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/"
                       if source in ("govuk", "ons") else "https://creativecommons.org/licenses/by/4.0/")
        if (source not in HOSTS or not d["url"].startswith("https://" + HOSTS[source])
                or not re.fullmatch("[a-zA-Z0-9_-]+", d["id"])
                or independent != (d["split"] == "external")
                or d["lang"] != ("en" if independent else "es")
                or (d.get("legacy") and d["split"] != "train")
                or manifest["sources"][source]["license"] != license_url):
            raise ValueError("Origen, licencia o partición inválida.")


def verify_overlap(splits):
    """Impide que plantillas muy similares aparezcan a ambos lados de la evaluación."""
    seen = []
    for split, rows in splits.items():
        for row in rows:
            words = re.findall(r"\w+", row.text.casefold())
            grams = set(zip(words, words[1:], words[2:]))
            for other, prior, key in seen:
                if other != split and len(grams & prior) > 0.25 * len(grams | prior):
                    raise ValueError(f"Solapamiento entre {row.id} y {key}.")
            seen.append((split, grams, row.id))


def fetch(url, limit):
    with urlopen(url, timeout=60) as response:
        if not response.url.startswith("https://"):
            raise ValueError("Descarga no segura.")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Descarga excesiva.")
    return data


def load(download=False):
    manifest = json.loads(MANIFEST.read_bytes())
    validate(manifest)
    splits = {key: [] for key in SIZES}
    for d in manifest["documents"]:
        identifier = d["id"]
        path = PREVIOUS / (identifier + ".raw") if d.get("legacy") else ROOT / "raw" / identifier
        missing = download and not path.exists()
        data = fetch(d["url"], 3_000_000) if missing else path.read_bytes()
        text = excerpt(data, d)
        if not text or sha256(text.encode()).hexdigest() != d["sha256"]:
            raise ValueError(f"Extracto modificado: {identifier}")
        if missing:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
        splits[d["split"]].append(Example(identifier, d["url"], d["label"], text))
    verify_overlap(splits)
    return splits


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    print({name: len(rows) for name, rows in load(parser.parse_args().download).items()})
