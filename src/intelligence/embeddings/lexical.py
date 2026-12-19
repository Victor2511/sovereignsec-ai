"""Representación dispersa para reordenar candidatos sin cambiar el índice persistido."""

from collections import Counter

from .embedder import tokens

_STOP = frozenset("""
a al ante como con cual cuales cuando de del el en entre es esta este ha hay la las lo los o
para por que se segun sin sobre su sus un una unos unas y
""".split())


def terms(text: str) -> list[str]:
    result = []
    for token in tokens(text):
        if token in _STOP:
            continue
        if token.isalpha() and len(token) > 4:
            if token.endswith(("les", "nes", "res", "des")) and len(token) >= 5 and not token.endswith(("bles", "ndes")):
                token = token[:-2]
            elif token.endswith(("as", "os", "es")):
                token = token[:-1]
        result.append(token)
    return result


def lexical_vector(text: str) -> Counter[str]:
    """Frecuencias de palabras de contenido. Las claves no sufren colisiones de hash."""
    return Counter(terms(text))
