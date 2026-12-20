# Fase 20 · Recuperación de controles y embeddings

Base `d55ab63`. Se conserva `legacy` como opción predeterminada. La alternativa local `hybrid` mejora el primer resultado y reduce referencias irrelevantes, pero pierde cobertura en las consultas difíciles. Se recomienda ampliar la evaluación antes de cambiar el modo general.

## Diseño y compatibilidad

El catálogo contiene 14 resúmenes propios. El [vector de 1.024 dimensiones](../src/intelligence/embeddings/embedder.py) conserva la normalización de texto, el hash con signo de palabras y pares, y la normalización L2. La prueba de huella binaria sigue verificando la representación original. Este vector sigue alimentando a ChromaDB y al clasificador documental.

El modo híbrido añade una [representación dispersa](../src/intelligence/embeddings/lexical.py) calculada en memoria. Usa palabras sin tildes, excluye palabras funcionales y aplica reglas sencillas para plurales en español. Conserva los identificadores compuestos. No se descargaron pesos ni se entrenó un modelo neuronal.

1. [ChromaStore](../src/memory/chroma_store.py) sanea la consulta antes de generar las dos representaciones. Busca hasta 32 candidatos de `semantic_grc`, o el límite del perfil si es mayor.
2. La [reordenación](../src/intelligence/rag/ranking.py) pondera términos por frecuencia inversa en los candidatos. El título puntúa doble y los códigos solicitados reciben peso adicional. Los empates conservan el orden de ChromaDB.
3. Se rechaza un candidato sin coincidencias, sin ninguno de los códigos solicitados o con una única coincidencia no numérica para una consulta de más de dos términos distintos. Si ninguno reúne las condiciones, se devuelve una lista vacía.
4. En el contexto del agente se conservan candidatos con al menos el 35 % de la mejor puntuación, hasta tres en lite o seis en full. Este valor es una heurística de relevancia. La llamada pública `query_controls` conserva la lista de candidatos hasta el máximo cuando hay coincidencias. La evaluación mide la ruta de [retrieve_controls](../src/intelligence/rag/retriever.py) que usan los agentes.
5. Los almacenes anteriores que solo implementan `query_controls` conservan su ruta. No se alteran las consultas genéricas, los identificadores, las colecciones, el formato de las sesiones, los contratos de CLI y Streamlit ni los pesos del clasificador.

## Evaluación reproducible

[Consultas y etiquetas](../data/datasets/rag_v1.json) · [Script](../scripts/evaluate_rag.py) · [Resultados detallados](evaluaciones/rag-v1.json)

Se utilizaron 58 consultas sintéticas en español. Las 44 de desarrollo incluyen 14 directas, 14 reformulaciones, cuatro códigos, cuatro consultas múltiples y ocho ajenas. El conjunto adicional de 14 retos incluye nueve con respuesta y cinco ajenas. Sus etiquetas se prepararon para esta revisión y no tienen validación externa. Hay 45 consultas con respuesta y 13 sin ella.

El script crea una colección temporal por perfil, siembra el catálogo una sola vez y la reabre con el método alternativo. Guarda las huellas del catálogo y del dataset, las referencias esperadas, las recuperadas y los encabezados presentes en el contexto. Utiliza un alcance fijo, sin hallazgos ni proveedor externo.

```powershell
python -m scripts.evaluate_rag | Set-Content -Encoding utf8 outputs/quality/rag-repeat.json
python -m pytest -q tests/integration/test_rag_quality.py
```

Crear previamente la carpeta de salida si no existe o ejecutar el primer comando sin redirección. Dos ejecuciones locales dieron las mismas métricas agregadas. En el método original variaron posiciones de algunos candidatos empatados. Se conserva una ejecución completa en Git.

| Perfil y método | Acierto inicial | MRR | Cobertura | Precisión | Abstención correcta |
|---|---:|---:|---:|---:|---:|
| Lite original | 82,22 % | 0,8519 | 87,78 % | 32,59 % | 0/13 |
| Lite híbrido | 91,11 % | 0,9111 | 91,11 % | 85,19 % | 13/13 |
| Full original | 82,22 % | 0,8667 | 95,56 % | 17,78 % | 0/13 |
| Full híbrido | 91,11 % | 0,9111 | 91,11 % | 85,19 % | 13/13 |

El acierto inicial mide si la primera referencia es una de las esperadas. MRR promedia el inverso de la primera posición correcta, con cero para los fallos. La cobertura promedia la fracción de referencias esperadas recuperadas por consulta. La precisión divide las coincidencias por las referencias devueltas y vale cero si se omite una respuesta esperada. Los cuatro indicadores se calculan sobre las 45 consultas con respuesta. Al devolver menos referencias, el filtro favorece la precisión y puede reducir cobertura.

La cobertura de encabezados visibles en el prompt coincidió con la cobertura de recuperación en los cuatro casos. Esta prueba no mide la fidelidad de citas generadas por un LLM ni la corrección de sus respuestas. Los agentes usan consultas predefinidas y pueden combinar referencias de pasos previos.

## Decisión de activación

En desarrollo, el híbrido recuperó todos los controles esperados. En los nueve retos con respuesta su cobertura cayó al 55,56 %, frente al 66,67 % en lite y al 88,89 % en full del original. El híbrido omitió tres respuestas válidas de las 45, entre ellas una consulta sobre permisos de entrada formulada sin la palabra «acceso». Otra consulta sobre impacto social de la IA devolvió una política general. Las reglas léxicas necesitan más evidencia sobre sinónimos y ambigüedad.

Para proponer un cambio de valor predeterminado, exigir en un conjunto independiente que ningún perfil pierda cobertura ni acierto inicial frente al original, que se rechace al menos el 90 % de consultas ajenas y que las abstenciones incorrectas no superen el 5 %. Estos son criterios propuestos para la siguiente evaluación, distintos de las pruebas de regresión del conjunto actual.

Para probar el modo híbrido en una terminal de PowerShell:

```powershell
$env:RAG_MODE = "hybrid"
python -m src.main run --profile lite
$env:RAG_MODE = "legacy"
```

Para Streamlit, reiniciar el proceso después de cambiar la opción en el entorno o en `.env`. No se requiere reindexar. La evaluación no altera el índice personal.

## Verificación

Se añadieron 12 pruebas. Se ejecutó `python -m pytest -q -ra --tb=short` con `RAG_MODE=legacy` y `RAG_MODE=hybrid`. Cada ejecución terminó con **457 aprobadas, tres omitidas y cero fallos**, en 67,91 s y 70,19 s respectivamente. Pasaron Ruff, `pip check` y `git diff --check`. Se comprobó la reapertura del mismo catálogo sin reindexar y la conservación de sus 14 documentos.

Las omisiones corresponden a los recursos opcionales `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. La fase 21 queda pendiente.
