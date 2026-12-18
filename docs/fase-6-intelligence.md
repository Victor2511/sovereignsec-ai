# Fase 6 · Inferencia, embeddings y RAG

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `ba95818ccac2695f2b4561775f536b27a4ede548`

## Arquitectura

El paquete [src/intelligence](../src/intelligence/) separa tres responsabilidades que antes se repartían entre el cliente del runtime, ChromaStore, los agentes y el grafo. Importar los tres subpaquetes no carga Streamlit, LangGraph ni ChromaDB.

| Módulo | Responsabilidad |
|---|---|
| [llm/client.py](../src/intelligence/llm/client.py) | Clasificar y sanear el texto con AegisDoc, gestionar el transporte HTTP y traducir errores a la API del MVP. |
| [llm/provider.py](../src/intelligence/llm/provider.py) | Validar destinos y construir solicitudes a Ollama o a la API externa compatible. Conserva la política de autorización y los parámetros de cada perfil. |
| [llm/response_parser.py](../src/intelligence/llm/response_parser.py) | Extraer texto de las dos estructuras de respuesta y rechazar respuestas vacías o no textuales. |
| [embeddings/embedder.py](../src/intelligence/embeddings/embedder.py) | Representar el texto localmente mediante hashing de términos y pares, seguido de normalización. |
| [rag/retriever.py](../src/intelligence/rag/retriever.py) | Recuperar controles desde un almacén con `query_controls`, sanear, eliminar duplicados al combinar y respetar la prioridad, el orden paralelo y el límite del perfil. |
| [rag/context_builder.py](../src/intelligence/rag/context_builder.py) | Componer el texto de inferencia con alcance, observaciones y referencias actuales. Limitar el tamaño sin cortar caracteres UTF-8. |

## Recorrido de una solicitud

1. LangGraph prepara el estado y solicita los controles iniciales mediante `retrieve_controls`. El grafo conserva los nodos y las transiciones previas.
2. ChromaStore sanea los documentos y consultas antes de generar vectores. ChromaDB mantiene el índice, la búsqueda y las colecciones. La representación léxica local tiene 1.024 dimensiones.
3. `AgentRuntime.complete` combina referencias actuales y anteriores para el estado. Para el texto de inferencia conserva solo las referencias de la consulta actual. Cuando el grafo consolida ramas paralelas, `interleave_controls` las intercala por posición.
4. El constructor reserva la mitad de la ventana configurada como presupuesto de bytes, siguiendo la convención del MVP. Es una aproximación, no un conteo de tokens del modelo.
5. El cliente vuelve a clasificar y sanear el texto antes del transporte. Los resultados mantienen el contrato de `SecurityState` y el tratamiento previo de errores.

## Compatibilidad y decisiones

La ruta recomendada para nuevas integraciones es `src.intelligence.llm`. El módulo [src/runtime/llm_client.py](../src/runtime/llm_client.py) reexporta las mismas clases para los consumidores actuales. La identidad de las excepciones se conserva, al igual que el nombre del registro de auditoría `src.runtime.llm_client`.

```python
from src.intelligence.llm import LLMClient
from src.runtime.llm_client import LLMClient as LegacyClient

assert LegacyClient is LLMClient
```

Ollama conserva el límite de contexto de 8192 en full y 4096 en lite con la configuración actual. Lite conserva `keep_alive=0`. La vía externa continúa deshabilitada por defecto y restringida a material público. No se añadieron proveedores, dependencias, descargas ni cambios en el archivo de entorno.

No se añadió otra función de similitud porque la consulta sigue delegada a ChromaDB. Tampoco se fragmentaron los documentos existentes. Cambiar la segmentación, el algoritmo o la dimensionalidad requeriría validar un índice separado antes de sustituir el actual. El entrenamiento y los modelos de la fase 7 quedan fuera de esta entrega.

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| [Fase 5](fase-5-caso-blue-team.md) | 278 | 275 | 0 | 3 | 51,98 s |
| Contratos nuevos de inteligencia | 12 | 12 | 0 | 0 | 0,19 s |
| Fase 6 completa | 290 | 287 | 0 | 3 | 61,13 s |

Los informes JUnit confirman que los 278 identificadores anteriores conservaron su resultado. Las tres omisiones corresponden a los datos externos opcionales de ELF, imagen de equipo y memoria. Los tiempos son observaciones de prueba y no constituyen una comparación controlada de rendimiento.

- Los [12 casos nuevos](../tests/unit/test_intelligence.py) comprueban la identidad de las clases, respuestas inválidas, normalización y huella binaria del vector anterior, saneamiento, orden de controles y límites UTF-8.
- En una copia de la fase 5 se creó un índice temporal con el catálogo base. La fase 6 reabrió el mismo índice sin volver a cargar los documentos. Para cada perfil se compararon cinco consultas y dos ejecuciones de GRC con inferencia simulada, con y sin consolidación. Coincidieron los diez resultados ordenados y los cuatro pares de texto de inferencia y estado.
- La suite se ejecutó en una exportación limpia del commit base con los cambios de código y pruebas superpuestos y comprobados por hash. Se usaron transportes simulados para probar inferencia, sin validar servidores reales ni modificar la colección de uso habitual.

Para repetir las pruebas en una copia aislada con el entorno virtual del proyecto activo:

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest -q tests/unit/test_intelligence.py --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase6.xml
```
