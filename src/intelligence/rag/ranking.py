"""Reordenación local de controles saneados por coincidencia ponderada."""

from collections import Counter
from math import log
import re
from statistics import median

from src.intelligence.embeddings.lexical import lexical_vector


_CODE = re.compile(r"(?:a(?:\.\d+){2,}|(?:llm|a)\d{2}|[a-z]{2}\.[a-z]{2}-\d{2})")


def rank_controls(query: str, candidates: list[str], limit: int, *, relevant_only: bool = False) -> list[str]:
    """El orden vectorial original desempata documentos con igual puntuación."""
    wanted = lexical_vector(query)
    if not wanted or not candidates:
        return []
    frequencies = Counter()
    vectors = []
    for document in candidates:
        header, _, body = document.partition("\n")
        reference, separator, title = header.partition(" | ")
        heading = lexical_vector(title if separator else header)
        codes = lexical_vector(reference) if separator else Counter()
        content = heading + codes + lexical_vector(body)
        frequencies.update(content.keys())
        vectors.append((heading, codes, content))

    requested = {term for term in wanted if _CODE.fullmatch(term)}
    weights = {term: 1 + log((len(vectors) + 1) / (frequencies[term] + 1)) for term in wanted}

    def score(index: int) -> float:
        heading, codes, content = vectors[index]
        hits = [term for term in wanted if term in content]
        if not hits or (requested and requested.isdisjoint(content)):
            return 0.0
        # Una palabra aislada dentro de una consulta extensa puede ser incidental.
        if len(hits) == 1 and len(wanted) > 2 and not any(c.isdigit() for c in hits[0]):
            return 0.0
        return sum(weights[t] * (1 + (t in heading) + 2 * (t in codes and t in requested))
                   for t in hits)

    scores = [score(i) for i in range(len(candidates))]
    ranked = sorted(range(len(candidates)), key=scores.__getitem__, reverse=True)
    best = scores[ranked[0]]
    if not best:
        return []
    # En el contexto del agente se descartan coincidencias débiles y relleno vectorial.
    threshold = best * 0.35 if relevant_only else 0
    return [candidates[i] for i in ranked[:limit] if scores[i] >= threshold]


MIN_COSINE = 0.84
MAX_GAP = 0.021
MIN_CONTRAST = 0.04


def semantic_controls(matches: list[tuple[str, float]], limit: int) -> list[str]:
    """Filtra por similitud absoluta y proximidad al primer resultado."""
    if not matches:
        return []
    best = matches[0][1]
    if best < MIN_COSINE:
        # Una consulta en otro idioma puede destacar sin alcanzar el umbral absoluto.
        if len(matches) >= 5 and best - median(score for _, score in matches) >= MIN_CONTRAST:
            return [matches[0][0]][:limit]
        return []
    threshold = max(MIN_COSINE, best - MAX_GAP)
    return [doc for doc, score in matches[:limit] if score >= threshold]


def fuse_controls(query: str, lexical: list[str], semantic: list[str], limit: int) -> list[str]:
    """Fusión por rango recíproco. Un código explícito restringe las referencias admisibles."""
    if any(_CODE.fullmatch(term) for term in lexical_vector(query)):
        return lexical[:limit]
    scores = Counter()
    for ranking in (lexical, semantic):
        for rank, doc in enumerate(dict.fromkeys(ranking), start=1):
            scores[doc] += 1 / (10 + rank)
    return [doc for doc, _ in scores.most_common(limit)]
