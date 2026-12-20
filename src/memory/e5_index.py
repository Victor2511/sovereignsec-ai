"""Índice auxiliar del catálogo GRC. Solo conserva vectores y huellas de texto saneado."""

from hashlib import sha256
from threading import Lock

from src.intelligence.embeddings.e5 import E5, SPEC

COLLECTION = "grc_e5_" + SPEC["revision"][:12] + "_cosine_v1"
_LOCK = Lock()


class E5Index:
    def __init__(self, client, folder):
        self.model = E5(folder)
        self.index = client.get_or_create_collection(
            name=COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"},
        )

    def search(self, source, query, limit):
        # El catálogo pequeño admite reconciliación completa, incluso tras altas en legacy.
        with _LOCK:
            docs = source.get(include=["documents"])["documents"]
            current = {sha256(doc.encode()).hexdigest(): doc for doc in docs}
            indexed = set(self.index.get(include=[])["ids"])
            missing = sorted(current.keys() - indexed)
            for start in range(0, len(missing), 64):
                batch = missing[start:start + 64]
                self.index.upsert(ids=batch, embeddings=[
                    self.model.encode(current[key], passage=True) for key in batch
                ])
            obsolete = indexed - current.keys()
            if obsolete:
                self.index.delete(ids=sorted(obsolete))
            if not current:
                return []
            vector = self.model.encode(query, passage=False)
            result = self.index.query(query_embeddings=[vector], n_results=min(limit, len(current)),
                                      include=["distances"])
            return [(current[key], 1 - distance)
                    for key, distance in zip(result["ids"][0], result["distances"][0], strict=True)
                    if key in current]
