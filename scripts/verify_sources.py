"""Verifica originales de la fase 21. La red solo se usa con --download."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import urlopen
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw/phase21"
MANIFEST = ROOT / "data/manifests/phase21.json"


def check_bytes(data, record):
    if len(data) != record["bytes"] or sha256(data).hexdigest() != record["sha256"]:
        raise ValueError(f"Contenido distinto al revisado para {record['file']}. Revisar la fuente.")


def verify(download=False):
    records = json.loads(MANIFEST.read_text(encoding="utf8"))["files"]
    texts = set()
    empty = 0
    for record in records:
        path = RAW / record["file"]
        if path.parent != RAW or not record["url"].startswith("https://"):
            raise ValueError("Ruta o fuente inválida.")
        if download and not path.exists():
            with urlopen(record["url"], timeout=90) as response:
                data = response.read(record["bytes"] + 1)
            check_bytes(data, record)
            RAW.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
        data = path.read_bytes()
        check_bytes(data, record)
        if path.suffix == ".xml":
            root = ET.fromstring(data)
            if (root.findtext(".//identificador") != path.stem
                    or len(root.findall(".//texto/p")) != record["paragraphs"]):
                raise ValueError("Documento BOE inesperado.")
        elif path.suffix == ".parquet":
            import pyarrow.parquet as pq

            rows = pq.read_table(path, columns=["language", "generated_text", "pii_spans"])
            if rows.num_rows != record["rows"]:
                raise ValueError("Recuento incorrecto.")
            for row in rows.to_pylist():
                text = " ".join(row["generated_text"].casefold().split())
                if not text or text in texts or row["language"] != "Spanish" or not row["pii_spans"]:
                    raise ValueError("Registro duplicado, incompleto o de otro idioma.")
                spans = json.loads(row["pii_spans"])
                if not isinstance(spans, list):
                    raise ValueError("Formato de anotaciones inesperado.")
                empty += not spans
                texts.add(text)
    print(f"Listas de anotaciones vacías: {empty}.")
    print(f"{len(records)} archivos verificados. Documentos sintéticos únicos en español: {len(texts)}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="Descargar solo los originales ausentes.")
    verify(parser.parse_args().download)
