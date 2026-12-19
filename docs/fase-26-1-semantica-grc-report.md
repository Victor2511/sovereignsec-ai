# Fase 26.1 · Inteligencia semántica de GRC y Report

Base `2e80001`. Se amplía el catálogo de nueve a trece skills. Las cuatro nuevas están asignadas a sus agentes y desactivadas por defecto. Se mantienen las 22 concesiones efectivas anteriores en lite y full. Las comprobaciones deterministas de cobertura y referencias continúan operativas.

## Activación y reversión

1. Preparar E5 según la [fase 26](fase-26-rag-e5.md). Si faltan los pesos, `python -m scripts.evaluate_rag_e5 --download --keep-index` los recupera y evalúa el índice aislado. Con los pesos ya preparados no hace falta red.
2. En [skills.yaml](../config/skills.yaml), pasar a `enabled: true` solo las entradas que se quieran probar. Los permisos proceden de [agents.yaml](../config/agents.yaml). Comprobarlos con `python -m src.skills` y reiniciar el proceso. No es necesario cambiar RAG_MODE. Para combinar la recuperación semántica y léxica se puede usar `RAG_MODE=e5_hybrid`.
3. Ejecutar `python -m src.main run --profile lite --skills` o consultar los resultados de skills de Streamlit. Para volver al comportamiento previo, desactivar las entradas y recrear el runtime.

El modelo se localiza mediante `E5_MODEL_DIR` o en `outputs/phase25/model` desde la raíz del proyecto. Se conserva la verificación SHA-256 del tokenizador y de los pesos. El proveedor usa CPU y carga bajo demanda. Las skills comparten una instancia de E5 entre sí, independiente de la instancia del índice RAG. La activación conjunta puede aumentar la memoria usada. Los vectores de cada solicitud se descartan tras la comparación.

## Revisión documental

Las [cuatro implementaciones](../src/skills/semantic.py) reciben textos saneados a través del [adaptador documental](../src/agents/_document_skills.py). Pasan por el ejecutor con permisos por agente y perfil y la instrumentación existente. Cada resultado usa la clave del identificador con el punto sustituido por guion bajo. No incluye el texto de entrada ni los vectores. Se presenta en el informe Markdown y en las vistas de CLI y Streamlit.

| Skill | Orientación de los índices | Qué señala |
|---|---|---|
| grc.evidence_mapping | Evidencia → control | El control recuperado de mayor afinidad con cada evidencia. Se excluye como evidencia el recuento generado por GRC. |
| grc.control_gap_semantic | Control → evidencia | La mejor evidencia por control. Las afinidades bajas y ausencias se proponen para revisión. |
| report.semantic_consistency | Frase → hallazgo | Compara cada frase de la síntesis asistida con el título, descripción y evidencia de cada hallazgo. Señala afinidad baja o diferencias en términos de negación. |
| report.citation_grounding | Frase con cita → control | Contrasta códigos explícitos ISO de anexo A, NIST y OWASP con los encabezados recuperados. Retira los códigos antes de comparar el texto. Una cita desconocida no se sustituye por un control parecido. |

Las posiciones comienzan en uno. Siguen el orden del anexo técnico, los controles recuperados y las frases de la síntesis separadas por saltos de línea o puntuación final seguida de espacio. Varias citas de la misma frase pueden generar varias filas. Sin síntesis asistida no se inventan afirmaciones para Report. Se usa la síntesis que se inserta en el Markdown, no el informe completo ni documentos externos.

La etiqueta de afinidad emplea coseno ≥ 0,84 como heurística inicial tomada del filtro absoluto de RAG. No es una probabilidad ni un umbral calibrado para estas tareas. La negación es una alerta léxica y puede equivocarse. La similitud no demuestra que una cita respalde jurídicamente una conclusión, ni que un control se cumpla. No se cambia la severidad, no se crean hallazgos semánticos y no se modifica el índice activo. El alcance se limita a los controles recuperados. Los 618 extractos del BOE no se incorporaron al catálogo de controles.

Si falla el backend, el resultado indica indisponibilidad, se registra una limitación y continúan las comprobaciones anteriores. Una omisión por fallo del modelo se distingue de una brecha. Las pruebas con entradas vacías no requieren cargar pesos.

## Portabilidad y evidencia

[Resultados por sistema](evaluaciones/semantica-26-1.json) · [Prueba local reproducible](../scripts/check_semantic_skills.py)

| Entorno | Python | tokenizers | Inferencia de cuatro skills |
|---|---|---|---|
| Windows | 3.12.10 | 0.23.3 | Correcta |
| Kali Linux en WSL | 3.14.7 | 0.23.3 | Correcta |
| Kali Linux en WSL | 3.14.7 | 1.0.0 | Correcta |

La API 1.0.0 de uv.lock requería compilar el tokenizador y no ofrecía los métodos anteriores. Se adaptó el cargador común para las dos API, incluido el evaluador de fase 25, sin modificar el bloqueo. Se usan rutas de pathlib, texto UTF-8 y componentes locales. Linux se probó con dependencias en un directorio temporal fuera del proyecto. No se modificó el Python del sistema. No se probó una instalación nativa de Canaima ni la aplicación completa en Linux.

El caso sintético de copias de seguridad produjo las mismas puntuaciones a cinco decimales en los tres entornos. Se propuso A.8.13 con 0,90728, se señaló afinidad baja para el control de redes con 0,83808, se marcó una negación pese a una similitud de 0,89634 y se identificó A.99.99 como código no recuperado. Son comprobaciones funcionales, no estimaciones de precisión. La prueba de integración adicional en Windows con Chroma temporal, E5 real y síntesis simulada produjo las cuatro secciones sin errores.

```bash
python -m scripts.check_semantic_skills
python -m pytest -q tests/unit/test_semantic_skills.py
python -m pytest -q tests/integration/test_semantic_agents.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase261-final.xml
python -m scripts.verify_delivery outputs/quality/phase261-final.xml
```

La suite final en Windows aprobó 523 pruebas, incluidas 11 nuevas, con cero fallos y tres omisiones por ausencia de las muestras opcionales ELF, AD1 y VMEM. En Linux pasaron las nueve pruebas unitarias de las skills. También pasaron Ruff, pip check, la verificación JUnit y los controles de CLI y Streamlit en Windows.
