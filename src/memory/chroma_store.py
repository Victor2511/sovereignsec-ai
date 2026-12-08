"""Memoria vectorial persistente con saneamiento previo y búsqueda sin conexión."""

import re
import unicodedata
from hashlib import blake2b, sha256
from itertools import chain, pairwise
from pathlib import Path
from typing import Literal

import chromadb
from chromadb.config import Settings

from src.privacy.aegisdoc import AegisDoc, Sensitivity
from src.runtime.profile_manager import PROJECT_ROOT, RuntimeProfile, load_environment, load_profile
from src.state.security_state import Finding

CollectionName = Literal["semantic_grc", "episodic_findings", "procedural_playbooks"]
_COLLECTIONS: tuple[CollectionName, ...] = ("semantic_grc", "episodic_findings", "procedural_playbooks")
_VECTOR_SIZE = 1024
_TOKEN = re.compile(r"[^\W_]+(?:[.-][^\W_]+)*")

# Referencias de las ediciones usadas en los resúmenes propios de este catálogo:
# https://www.iso.org/standard/27001
# https://www.services.bis.gov.in/tmp/LITD38624566_23072024_2.pdf
# https://doi.org/10.6028/NIST.CSWP.29
# https://top10.owasp.org/2025/
# https://genai.owasp.org/llm-top-10/
_BASELINE_CONTROLS = (
    ("ISO/IEC 27001:2022", "A.5.15", "Control de acceso",
     "Definir reglas de acceso físico y lógico según los requisitos de negocio y protección de la información."),
    ("ISO/IEC 27001:2022", "A.5.24", "Preparación para incidentes",
     "Planificar la respuesta a incidentes, con procesos, funciones y responsabilidades establecidos."),
    ("ISO/IEC 27001:2022", "A.8.13", "Copias de seguridad",
     "Conservar respaldos de datos, software y sistemas, y probarlos con la frecuencia fijada en la política."),
    ("ISO/IEC 42001:2023", "A.2.2", "Política de IA",
     "Documentar la política organizacional para desarrollar o utilizar sistemas de inteligencia artificial."),
    ("ISO/IEC 42001:2023", "A.5.2", "Evaluación de impacto de sistemas de IA",
     "Establecer un proceso para evaluar consecuencias sobre personas, grupos y la sociedad."),
    ("ISO/IEC 42001:2023", "A.6.2.6", "Operación y monitoreo de sistemas de IA",
     "Definir cómo se opera y supervisa el sistema de IA durante su uso."),
    ("NIST CSF 2.0", "GV.PO-01", "Política de gestión del riesgo",
     "Establecer y comunicar la política de riesgo de ciberseguridad según el contexto y las prioridades de la organización."),
    ("NIST CSF 2.0", "PR.AA-01", "Identidades y credenciales",
     "Gestionar las identidades y credenciales de usuarios, servicios y equipos autorizados."),
    ("NIST CSF 2.0", "DE.CM-01", "Monitoreo de redes",
     "Supervisar redes y servicios de red para detectar señales de eventos adversos."),
    ("OWASP Top 10:2025", "A01:2025", "Fallos de control de acceso",
     "Aplicar autorización del lado del servidor para cada recurso y verificar los permisos del solicitante."),
    ("OWASP Top 10:2025", "A02:2025", "Configuración insegura",
     "Adoptar configuraciones seguras reproducibles y deshabilitar funciones y cuentas innecesarias."),
    ("OWASP LLM Top 10:2025", "LLM01:2025", "Inyección de instrucciones (prompt injection)",
     "Tratar el contenido externo como datos, limitar permisos y exigir revisión humana en acciones críticas."),
    ("OWASP LLM Top 10:2025", "LLM02:2025", "Divulgación de información sensible",
     "Minimizar y sanear datos confidenciales, y controlar el acceso al contexto y a los resultados."),
    ("OWASP LLM Top 10:2025", "LLM05:2025", "Procesamiento inseguro de salidas",
     "Validar y codificar las salidas del modelo antes de pasarlas a otros componentes."),
)


def _embed(text: str) -> list[float]:
    # El hash de términos y pares de términos es estable entre procesos y no descarga modelos.
    normalized = unicodedata.normalize("NFKD", text.casefold())
    words = _TOKEN.findall("".join(char for char in normalized if not unicodedata.combining(char)))
    vector = [0.0] * _VECTOR_SIZE
    phrases = (f"{left} {right}" for left, right in pairwise(words))
    for token in chain(words, phrases):
        digest = blake2b(token.encode("utf-8"), digest_size=4).digest()
        bucket = int.from_bytes(digest, "little") % _VECTOR_SIZE
        vector[bucket] += -1.0 if digest[-1] & 1 else 1.0
    norm = sum(weight * weight for weight in vector) ** 0.5
    return [weight / norm for weight in vector] if norm else vector


class ChromaStore:
    def __init__(
        self,
        persist_dir: str | Path | None = None,
        *,
        profile: RuntimeProfile | None = None,
    ) -> None:
        settings = load_environment()
        if persist_dir is None:
            configured_path = settings.get("CHROMA_PERSIST_DIR", "data/chroma_db").strip()
            if not configured_path:
                raise ValueError("CHROMA_PERSIST_DIR está vacío.")
            path = Path(configured_path).expanduser()
            persist_dir = PROJECT_ROOT / path
        if not str(persist_dir).strip():
            raise ValueError("La ruta de persistencia de ChromaDB está vacía.")
        self._profile = profile if profile is not None else load_profile(environ=settings)
        self._aegisdoc = AegisDoc()
        self._client = chromadb.PersistentClient(
            path=str(Path(persist_dir).expanduser().resolve()),
            settings=Settings(anonymized_telemetry=False, chroma_otel_granularity="none"),
        )
        self._collections = {
            name: self._client.get_or_create_collection(name=name, embedding_function=None)
            for name in _COLLECTIONS
        }

    def index_document(
        self,
        collection: CollectionName,
        document_id: str,
        text: str,
        *,
        sensitivity: Sensitivity = "internal",
    ) -> None:
        """Crea o reemplaza un documento después de sanear su contenido."""
        self._upsert_documents(collection, [(document_id, text)], sensitivity)

    def index_finding(self, finding: Finding) -> None:
        text = "\n".join((
            finding["title"], finding["agent"], finding["category"], finding["severity"], finding["description"],
            finding["evidence_sanitized"], finding["remediation"], ", ".join(finding["frameworks"]),
        ))
        self.index_document("episodic_findings", finding["id"], text)

    def seed_baseline_controls(self) -> None:
        """Carga o actualiza los controles base sin duplicarlos."""
        documents = [
            (f"{framework}/{code}", f"{framework} {code} | {title}\n{summary}")
            for framework, code, title, summary in _BASELINE_CONTROLS
        ]
        self._upsert_documents("semantic_grc", documents, "public")

    def query_controls(self, text: str) -> list[str]:
        """Devuelve hasta rag_top_k controles aptos para SecurityState.retrieved_controls."""
        return self.query_documents("semantic_grc", text, limit=self._profile.rag_top_k)

    def query_documents(self, collection: CollectionName, text: str, *, limit: int = 3) -> list[str]:
        source = self._collections[collection]
        if limit < 1:
            raise ValueError("El límite de resultados debe ser positivo.")
        query = self._aegisdoc.sanitize(text).sanitized_context
        if not query.strip():
            return []
        count = source.count()
        if not count:
            return []
        result = source.query(
            query_embeddings=[_embed(query)],
            n_results=min(limit, count),
            include=["documents"],
        )
        documents = result["documents"]
        return documents[0] if documents else []

    def _upsert_documents(
        self, collection: CollectionName, documents: list[tuple[str, str]], sensitivity: Sensitivity
    ) -> None:
        destination = self._collections[collection]
        ids: list[str] = []
        sanitized: list[str] = []
        for document_id, text in documents:
            context = self._aegisdoc.sanitize(text, sensitivity=sensitivity).sanitized_context
            if not document_id.strip() or not context.strip():
                raise ValueError("El identificador y el contenido del documento son obligatorios.")
            # El identificador original puede contener datos privados.
            ids.append(sha256(document_id.encode("utf-8")).hexdigest())
            sanitized.append(context)
        destination.upsert(ids=ids, documents=sanitized, embeddings=[_embed(text) for text in sanitized])
