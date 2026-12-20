# Fase 26 · E5 opcional para recuperar controles GRC

**Se mantiene `legacy` por defecto.** La fusión E5 acertó la primera referencia en 42 de 45 consultas en español y rechazó las 13 ajenas. En full su cobertura fue 93,33 %, frente al 95,56 % original. Todavía no cumple el criterio de conservar la cobertura en ambos perfiles de la [fase 20](fase-20-evaluacion-rag.md).

## Funcionamiento

| RAG_MODE | Candidatos y orden |
|---|---|
| `legacy` | Representación léxica de 1.024 dimensiones de la colección original. |
| `hybrid` | Reordenación léxica de fase 20 por frecuencia, título y códigos. |
| `e5` | Similitud coseno en la colección independiente de 384 dimensiones. |
| `e5_hybrid` | Fusión de las listas léxica reordenada y semántica. |

El [proveedor E5](../src/intelligence/embeddings/e5.py) reutiliza los pesos ONNX int8 de [fase 25](fase-25-corpus-multilingue.md). Se fijan la revisión y las huellas de pesos y tokenizador. Solo se carga al consultar controles con E5. Funciona en CPU sin red. El texto saneado lleva el prefijo `query: ` para consultas y `passage: ` para controles. Se trunca a 512 tokens incluidos los especiales, se promedian estados sin relleno y se aplica normalización L2. La evaluación documental anterior conserva su propio tratamiento de ventanas.

El [índice auxiliar](../src/memory/e5_index.py) se llama `grc_e5_614241f622f5_cosine_v1`. Es una colección Chroma independiente en el mismo directorio de persistencia de cada instancia. El piloto se creó en `outputs/phase26/chroma/`, separado de la memoria personal. Los 14 resúmenes del catálogo de controles constituyen la fuente de la comparación. Los 200 extractos de clasificación documental, historiales, hallazgos y procedimientos privados no se importan al catálogo.

Al consultar, se cotejan las huellas de los textos de `semantic_grc` con las del índice auxiliar. Se codifican solo los textos nuevos o modificados y se retiran las huellas obsoletas de la colección auxiliar. Esta conserva vectores e identificadores SHA-256, sin duplicar textos. No se modifica el índice léxico para activar E5. La reconciliación recorre el catálogo completo y serializa las búsquedas E5 dentro del proceso. Conviene revisar su coste antes de ampliar el volumen de controles.

[ChromaStore](../src/memory/chroma_store.py) conserva las operaciones genéricas de Chroma. Si faltan pesos o dependencias, falla la verificación o se produce un error de inferencia, el almacén usa `hybrid` durante el resto de su vida. Registra la clase del error sin consulta ni detalles privados. `e5_status` distingue disabled, pending, ready y fallback. Una abstención válida no activa el respaldo. El evaluador interrumpe la comparación si detecta respaldo.

### Selección para el contexto

- [Filtro semántico y fusión](../src/intelligence/rag/ranking.py). Se recuperan hasta 32 candidatos por lista. Se exige coseno ≥ 0,84 y una diferencia máxima de 0,021 respecto al primero. Si el mejor queda por debajo de 0,84 y hay al menos cinco candidatos, se admite solo el primero si supera la mediana en 0,04 o más.
- La fusión suma `1 / (10 + posición)` por lista, empezando en uno. Un empate favorece el orden léxico. Cuando se pide un código concreto la fusión respeta el filtro léxico de identificadores. E5 puro no comprueba códigos y devolvió controles para un identificador inexistente.
- `query_controls` completa la lista pública con candidatos semánticos si hay resultados admitidos. `query_context_controls` solo entrega los filtrados al agente. Los límites son tres en lite y seis en full. La comparación mide el contexto del agente a través de `retrieve_controls`.

## Resultados

[Consultas en español](../data/datasets/rag_v1.json) · [Consultas en inglés](../data/datasets/rag_en_v1.json) · [Informe por consulta](evaluaciones/rag-e5.json) · [Tiempos medios](evaluaciones/rag-e5-tiempos.json)

Las 58 preguntas en español incluyen 44 de desarrollo y 14 retos. El acierto inicial, la cobertura media de referencias esperadas y la precisión media se calculan sobre las 45 con respuesta. La última columna mide las 13 sin respuesta. La cobertura de encabezados presentes en el prompt coincidió con la de recuperación. La prueba no evalúa respuestas generadas por un LLM.

| Método | Acierto inicial | Cobertura | Precisión | Rechazos correctos |
|---|---:|---:|---:|---:|
| Original lite | 82,22 % | 87,78 % | 32,59 % | 0/13 |
| Original full | 82,22 % | 95,56 % | 17,78 % | 0/13 |
| Reordenación léxica, ambos | 91,11 % | 91,11 % | 85,19 % | 13/13 |
| E5, ambos | 82,22 % | 84,44 % | 81,11 % | 12/13 |
| Fusión E5, ambos | **93,33 %** | 93,33 % | **85,19 %** | **13/13** |

En los nueve retos con respuesta, la fusión acertó seis primeros resultados frente a cinco del reordenador anterior. Omitió la consulta de entrada a instalaciones y la de ciclo de vida de cuentas. En impacto social de la IA propuso la política general. En el total con respuesta hubo 2/45 abstenciones incorrectas (4,44 %).

### Consultas en inglés sobre controles en español

Se redactaron 14 consultas con respuesta y seis ajenas. Con el [umbral absoluto inicial](evaluaciones/rag-e5-absoluto.json), E5 y la fusión acertaron 2/14. Tras observar esas omisiones se añadió el contraste con la mediana, tomando como referencia la separación observada en el desarrollo español. El resultado inglés es **exploratorio** porque se reutilizó la muestra para comprobar el cambio.

| Método | Acierto inicial | Rechazos correctos |
|---|---:|---:|
| Original | 1/14 | 0/6 |
| Reordenación léxica | 0/14 | 6/6 |
| E5 | 9/14 | 6/6 |
| Fusión E5 | 9/14 | 6/6 |

En full, la consulta media con el modelo ya cargado, incluidos recuperación, saneamiento y armado del prompt, tardó 1,88 ms en legacy, 2,06 ms en hybrid, 4,82 ms en e5 y 6,45 ms en e5_hybrid. Se midieron 78 consultas por modo en cada perfil. Los tiempos varían por equipo y no incluyen el primer arranque. Las dos rutas E5 reprodujeron sus listas y métricas al reconstruir la colección en un directorio temporal. Hay empates variables en legacy.

## Reproducción y reversión

Desde el entorno de proyecto con NumPy, ONNX Runtime y tokenizers de fase 25. La primera orden descarga solo los archivos E5 ausentes y conserva el piloto. La segunda realiza una evaluación sin red sobre una colección temporal.

```powershell
python -m scripts.evaluate_rag_e5 --download --keep-index
python -m scripts.evaluate_rag_e5
```

El [evaluador](../scripts/evaluate_rag_e5.py) escribe las métricas y tiempos en `outputs/phase26/`. Para probar la recuperación en la CLI, usar una terminal con las siguientes variables. Streamlit lee los mismos valores al iniciar su proceso.

```powershell
$env:RAG_MODE = "e5_hybrid"
$env:E5_MODEL_DIR = "outputs/phase25/model"
python -m src.main run --profile lite
$env:RAG_MODE = "legacy"
```

Volver a crear el proceso o el almacén después del cambio. La reversión no exige borrar ni reconstruir el índice original. Antes de proponer una activación general conviene medir una muestra bilingüe nueva con sinónimos, códigos inexistentes, consultas combinadas y controles de más editores.

## Verificación sobre la base 4df89a1

La suite final con el modo predeterminado registró **512 aprobadas, tres omitidas y cero fallos**. Se añadieron 14 pruebas. Se omitieron los tres recursos forenses opcionales ELF, AD1 y VMEM. Pasaron Ruff, pip check, git diff --check, la validación de JUnit y las comprobaciones de CLI y Streamlit. La verificación de entrega simula un proveedor LLM sin configurar.

Las pruebas específicas de flujo, almacenamiento y RAG aprobaron 42/42 con `e5` y 42/42 con `e5_hybrid`. Dos fallos iniciales por el número de candidatos motivaron la separación entre resultados públicos y contexto. Durante una ejecución simultánea de las suites se produjo un error de lectura HNSW de Chroma en una prueba de full. La prueba individual y el grupo híbrido completo pasaron al repetirlos por separado. No se determinó la causa.

```powershell
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase26-final.xml
python -m scripts.verify_delivery outputs/quality/phase26-final.xml
$env:RAG_MODE = "e5_hybrid"
python -m pytest -q tests/test_workflow_smoke.py tests/test_chroma_store.py tests/integration/test_rag_quality.py tests/integration/test_rag_e5.py
$env:RAG_MODE = "legacy"
```
