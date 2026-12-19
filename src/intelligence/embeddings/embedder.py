"""Vectores léxicos deterministas. Cambiar el algoritmo exigiría versionar los índices."""

import re
import unicodedata
from hashlib import blake2b
from itertools import chain, pairwise

VECTOR_SIZE = 1024
_TOKEN = re.compile(r"[^\W_]+(?:[.-][^\W_]+)*")


def tokens(text: str) -> list[str]:
    normalized = unicodedata.normalize("NFKD", text.casefold())
    return _TOKEN.findall("".join(char for char in normalized if not unicodedata.combining(char)))


def embed(text: str) -> list[float]:
    # El hash de términos y pares de términos es estable entre procesos y no descarga modelos.
    words = tokens(text)
    vector = [0.0] * VECTOR_SIZE
    phrases = (f"{left} {right}" for left, right in pairwise(words))
    for token in chain(words, phrases):
        digest = blake2b(token.encode("utf-8"), digest_size=4).digest()
        bucket = int.from_bytes(digest, "little") % VECTOR_SIZE
        vector[bucket] += -1.0 if digest[-1] & 1 else 1.0
    norm = sum(weight * weight for weight in vector) ** 0.5
    return [weight / norm for weight in vector] if norm else vector
