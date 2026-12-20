# Arquitectura Técnica — SovereignSec AI v2.0

La [fase 1 de la migración](fase-1-contratos-core.md) define la firma de los agentes de dominio y los contratos tipados de las futuras skills.

La [fase 2](fase-2-registro-permisos.md) incorpora el registro local, la configuración de permisos por agente y perfil y la ejecución explícita de capacidades documentales.

La [fase 3](fase-3-skills-documentales.md) conecta GRC y Report al ejecutor para resumir hallazgos y contar palabras de títulos saneados en ambos perfiles.

La [fase 4](fase-4-servicios-sesiones.md) separa la composición de informes y la gestión de sesiones. Los historiales se guardan en `data/sessions/` y se importan desde las rutas anteriores al primer uso.

La [fase 5](fase-5-caso-blue-team.md) mantiene la API de `blue_team_case.py` para la CLI y Streamlit y separa la gestión de evidencias, las consultas, la ordenación de referencias y los informes en `src/services/blue_team/`.

La [fase 6](fase-6-intelligence.md) separa la inferencia LLM, los embeddings locales y la recuperación de contexto en `src/intelligence/`. ChromaDB sigue a cargo de la persistencia y la búsqueda vectorial.

La [fase 7](fase-7-deep-learning.md) incorpora inferencia documental opcional en CPU con pesos locales y activación explícita para el perfil full. El flujo del MVP no depende del clasificador.

La [fase 8](fase-8-entrenamiento-documental.md) añade entrenamiento y evaluación fuera del flujo de ejecución del MVP. El experimento reutiliza el clasificador de la fase 7 con un registro de modelos aislado en `outputs/documental_v1/`.

La [fase 9](fase-9-observabilidad.md) incorpora `src/observability/`. Cada invocación de GRC o Report comparte una traza con sus skills. El clasificador registra el estado y la versión del modelo. La auditoría se activa en `config/logging.yaml` y queda fuera de `SecurityState`.

La [fase 10](fase-10-cierre.md) cierra la migración con la fábrica compartida de `runtime/dependencies.py`, los adaptadores de ramas de `graph/nodes.py` y la consolidación de `graph/reducers.py`. El cliente de inferencia reside en `intelligence/llm/` y mantiene la ruta anterior para consumidores existentes.

La [fase 11](fase-11-catalogo-skills.md) centraliza los agentes y las implementaciones de confianza en `src/skills/catalog.py`. El ejecutor y la consulta de permisos usan el mismo cargador. La auditoría reconoce las identidades del catálogo independientemente de los permisos concedidos.

La [fase 12](fase-12-skills-grc-report.md) incorpora `grc.evidence_coverage` y `report.validate_references`. El adaptador documental extrae los campos mínimos de la entrada saneada de cada agente. El ejecutor comprueba los permisos y el agente conserva los resultados JSON en `SecurityState.artifacts`.

La [fase 13](fase-13-privacidad-ia.md) conecta Aegis y AI Safety con el ejecutor mediante `src/agents/_privacy_skills.py`. Las entradas tipadas contienen recuentos por categoría o identificadores de reglas y severidades. Las dos vistas de Streamlit validan los resultados JSON antes de mostrarlos.

La [fase 14](fase-14-skills-documentales.md) incorpora `src/agents/_domain_documents.py`. Blue Team aporta fechas, Cloud Sec aporta códigos locales y Red Team aporta indicadores de presencia de campos. Cada agente conserva su propio resultado JSON. LangGraph combina los artefactos de las ramas sin modificar el contrato del estado.

La [fase 15](fase-15-calibracion-documental.md) separa la selección de pesos, la calibración de confianza y la evaluación final. La temperatura queda integrada en la última capa de `document_mlp_v1`. Se conserva el formato NPZ de la fase 7 y se valida la exportación con el clasificador del MVP en una carpeta aislada.

La [fase 16](fase-16-integridad.md) combina cambios independientes de sesiones locales, avisa de conflictos de edición y conserva los hallazgos con identificadores repetidos. Cada rama paralela puede retirar sus propios artefactos. La persistencia usa `filelock`, incluido en las dependencias del proyecto.

La [fase 17](fase-17-resultados-skills.md) incorpora `src/services/skill_results.py` para validar las once asignaciones y presentar sus resultados en la CLI y Streamlit. El formato JSON v1 identifica agente, skill, perfil y estado, y se consulta sin ejecutar el grafo ni incorporar archivos importados al caso.

La [fase 18](fase-18-observabilidad-avanzada.md) correlaciona el grafo, los agentes y las skills con una traza local por ejecución. La auditoría sigue desactivada por defecto. Incluye rotación, retención y recuento de descartes. Consulta las últimas trazas con `python -m src.observability.metrics --recent 5` y selecciona una mediante `--trace ID`.

La [fase 19](fase-19-automatizacion-calidad.md) añade instalaciones reproducibles con `uv.lock` y verificaciones de GitHub Actions para Windows. Se comprueban la instalación base y el extra `dl`, las dependencias, Ruff, la suite completa, la CLI y Streamlit. La instalación habitual con pip sigue disponible.

La [fase 20](fase-20-evaluacion-rag.md) compara la recuperación original con la reordenación léxica opcional `RAG_MODE=hybrid`. Se mantiene `legacy` por defecto para preservar la cobertura en consultas difíciles. Ambos modos comparten el índice actual. Ejecuta `python -m scripts.evaluate_rag` para comparar ambos perfiles en colecciones temporales.

La [fase 21](fase-21-fuentes-documentales.md) registra las fuentes del BOE y Gretel AI en un manifiesto. Recupera los originales locales con `python -m scripts.verify_sources --download` y verifica las huellas sin red con `python -m scripts.verify_sources`.

La [fase 22](fase-22-dataset-documental-v3.md) prepara 2.298 ejemplos de clasificación y 618 extractos normativos por separado. Ejecuta `python -m scripts.build_document_v3` tras verificar las fuentes. El proceso no entrena modelos ni modifica el índice activo.

La [fase 23](fase-23-clasificador-documental-v3.md) entrena y calibra v3 con `python -m scripts.train_document_v3`. El piloto sigue desactivado tras comparar las tres versiones en 63 casos nuevos y 128 históricos.

La [fase 24](fase-24-documentos-reales.md) compara v3 con dos variantes entrenadas con documentos reales. El piloto equilibrado acierta 5 de 12 casos externos frente a 3 de v3 y sigue desactivado.

La [fase 25](fase-25-corpus-multilingue.md) reúne 200 documentos reales y compara E5 y MiniLM multilingües con los vectores léxicos. E5 acierta 24/32 en español y 51/56 en inglés. La evaluación permanece fuera del MVP.

La [fase 26](fase-26-rag-e5.md) añade `RAG_MODE=e5` y `RAG_MODE=e5_hybrid` con una colección GRC independiente. Ejecuta `python -m scripts.evaluate_rag_e5 --download --keep-index` para preparar el piloto. Se conserva `legacy` por defecto.

La [fase 26.1](fase-26-1-semantica-grc-report.md) incorpora cuatro skills opcionales de revisión semántica para GRC y Report. Se habilitan por separado en `config/skills.yaml`. Ejecuta `python -m scripts.check_semantic_skills` para verificar E5 local sin cambiar permisos.

La [fase 27](fase-27-ai-safety.md) incorpora la clasificación multietiqueta opcional de AI Safety con E5 local. Ejecuta `python -m scripts.check_ai_safety --demo` para ver las 32 predicciones de prueba sin cambiar permisos.

La [fase 29](fase-29-anomalias-blue-team.md) incorpora un autoencoder local opcional para Blue Team, desactivado por defecto. Ejecuta `python -m scripts.check_blue_anomaly --demo` para ver dos ventanas de eventos sintéticos sin modificar la configuración.

La [fase 31](fase-31-calidad-red-team.md) añade la revisión opcional de la claridad de las medidas correctivas de Red Team con E5 local. Ejecuta `python -m scripts.check_red_quality --demo` para comparar las 20 decisiones con las etiquetas esperadas.

La [fase 32](fase-32-evaluacion-pilotos.md) evalúa AI Safety, Blue Team y Red Team en una sola ejecución local. Usa `python -m scripts.evaluate_pilots` para ver las métricas por tarea o añade `--json` para obtener el informe estructurado.

La [fase 33](fase-33-observabilidad-dl.md) añade métricas locales de inferencia, respaldo y latencia por modelo. Ejecuta `python -m scripts.check_dl_observability` para probar los tres pilotos en un registro temporal o `python -m src.observability.metrics --dl` para consultar la auditoría local.

La [fase 34](fase-34-optimizacion-dl.md) evita cargas simultáneas del mismo E5 y cálculos repetidos dentro de cada lote. Ejecuta `python -m scripts.benchmark_dl` para medir los tres pilotos con entradas sintéticas.

La [fase 35](fase-35-linux.md) incorpora un lanzador para Linux, validado en Debian 13.5 bajo WSL, y amplía la configuración de CI a Windows y Ubuntu. La validación nativa de Canaima queda para la fase 36.

La [guía de Ollama y DeepSeek](ollama-deepseek.md) describe el selector global de la fase 35.1. En **GRC Líder → Análisis documental con los siete agentes** se puede elegir Ollama, DeepSeek o el modo híbrido. Solo las notas expresamente autorizadas y aceptadas por AegisDoc pueden salir a la nube.
