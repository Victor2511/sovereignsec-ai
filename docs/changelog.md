# Changelog — SovereignSec AI

## Sin publicar

- La [guía de Ollama y DeepSeek](ollama-deepseek.md) describe el selector global de la fase 35.1. En **GRC Líder → Análisis documental con los siete agentes** se puede elegir Ollama, DeepSeek o el modo híbrido. Solo las notas expresamente autorizadas y aceptadas por AegisDoc pueden salir a la nube.

- La [fase 35](fase-35-linux.md) incorpora un lanzador para Linux, validado en Debian 13.5 bajo WSL, y amplía la configuración de CI a Windows y Ubuntu. La validación nativa de Canaima queda para la fase 36.

- La [fase 34](fase-34-optimizacion-dl.md) evita cargas simultáneas del mismo E5 y cálculos repetidos dentro de cada lote. Ejecuta `python -m scripts.benchmark_dl` para medir los tres pilotos con entradas sintéticas.

- La [fase 33](fase-33-observabilidad-dl.md) añade métricas locales de inferencia, respaldo y latencia por modelo. Ejecuta `python -m scripts.check_dl_observability` para probar los tres pilotos en un registro temporal o `python -m src.observability.metrics --dl` para consultar la auditoría local.

- La [fase 32](fase-32-evaluacion-pilotos.md) evalúa AI Safety, Blue Team y Red Team en una sola ejecución local. Usa `python -m scripts.evaluate_pilots` para ver las métricas por tarea o añade `--json` para obtener el informe estructurado.

- La [fase 31](fase-31-calidad-red-team.md) añade la revisión opcional de la claridad de las medidas correctivas de Red Team con E5 local. Ejecuta `python -m scripts.check_red_quality --demo` para comparar las 20 decisiones con las etiquetas esperadas.

- La [fase 29](fase-29-anomalias-blue-team.md) incorpora un autoencoder local opcional para Blue Team, desactivado por defecto. Ejecuta `python -m scripts.check_blue_anomaly --demo` para ver dos ventanas de eventos sintéticos sin modificar la configuración.

- La [fase 27](fase-27-ai-safety.md) incorpora la clasificación multietiqueta opcional de AI Safety con E5 local. Ejecuta `python -m scripts.check_ai_safety --demo` para ver las 32 predicciones de prueba sin cambiar permisos.

- La [fase 26.1](fase-26-1-semantica-grc-report.md) incorpora cuatro skills opcionales de revisión semántica para GRC y Report. Se habilitan por separado en `config/skills.yaml`. Ejecuta `python -m scripts.check_semantic_skills` para verificar E5 local sin cambiar permisos.

- La [fase 26](fase-26-rag-e5.md) añade `RAG_MODE=e5` y `RAG_MODE=e5_hybrid` con una colección GRC independiente. Ejecuta `python -m scripts.evaluate_rag_e5 --download --keep-index` para preparar el piloto. Se conserva `legacy` por defecto.

- La [fase 25](fase-25-corpus-multilingue.md) reúne 200 documentos reales y compara E5 y MiniLM multilingües con los vectores léxicos. E5 acierta 24/32 en español y 51/56 en inglés. La evaluación permanece fuera del MVP.

- La [fase 24](fase-24-documentos-reales.md) compara v3 con dos variantes entrenadas con documentos reales. El piloto equilibrado acierta 5 de 12 casos externos frente a 3 de v3 y sigue desactivado.

- La [fase 23](fase-23-clasificador-documental-v3.md) entrena y calibra v3 con `python -m scripts.train_document_v3`. El piloto sigue desactivado tras comparar las tres versiones en 63 casos nuevos y 128 históricos.

- La [fase 22](fase-22-dataset-documental-v3.md) prepara 2.298 ejemplos de clasificación y 618 extractos normativos por separado. Ejecuta `python -m scripts.build_document_v3` tras verificar las fuentes. El proceso no entrena modelos ni modifica el índice activo.

- La [fase 21](fase-21-fuentes-documentales.md) registra las fuentes del BOE y Gretel AI en un manifiesto. Recupera los originales locales con `python -m scripts.verify_sources --download` y verifica las huellas sin red con `python -m scripts.verify_sources`.

- Se añadió la [evaluación RAG](fase-20-evaluacion-rag.md) con 58 consultas, métricas de recuperación y abstención, y reordenación híbrida opcional sin migrar los vectores del MVP.

- Se incorporó [integración continua y control de calidad](fase-19-automatizacion-calidad.md) con dos instalaciones bloqueadas, compatibilidad de adaptadores y validación de omisiones. Se separaron el OCR compartido y la conversión de respuestas del historial de Blue Team.

- Se añadió [observabilidad avanzada](fase-18-observabilidad-avanzada.md) con trazas por ejecución, consulta por identificador, rotación entre procesos locales y contadores de eventos escritos y descartados.

- Se integraron los [resultados de skills en la CLI y Streamlit](fase-17-resultados-skills.md) con salida opcional de texto y JSON, paneles locales y un visor independiente en GRC.

- Se corrigieron [tres problemas de integridad](fase-16-integridad.md) en los historiales concurrentes, las colisiones de hallazgos y la retirada de artefactos al combinar ramas.

- Se amplió el [corpus documental sintético y su evaluación](fase-15-calibracion-documental.md) con calibración por temperatura, comparación con el piloto anterior y exportación aislada compatible con el MVP. La activación sigue pendiente de validación.

- Se incorporaron [tres skills documentales](fase-14-skills-documentales.md) con permisos separados para Blue Team, Cloud Sec y Red Team en ambos perfiles. El catálogo alcanza nueve skills y 22 permisos efectivos.

- Se añadieron [estadísticas de redacción y clasificación de riesgos de IA](fase-13-privacidad-ia.md) con permisos exclusivos y trazas locales. Las nuevas decisiones contextuales de Aegis conservan categorías y recuentos sin incluir los nombres originales.

- Se añadieron [cobertura documental de GRC y validación de referencias de Report](fase-12-skills-grc-report.md) con permisos independientes en lite y full, resultados JSON y avisos en los informes.

- Se unificaron las identidades del [catálogo de skills y la auditoría](fase-11-catalogo-skills.md). El comando `python -m src.skills` permite revisar las asignaciones y los permisos efectivos de los siete agentes.

- Se cerró la [migración del MVP](fase-10-cierre.md). La CLI, LangGraph y tres vistas de Streamlit comparten la construcción del runtime. Se separaron las ramas paralelas y la consolidación del grafo y se verificaron los adaptadores en uso.

- Se añadió [auditoría documental opcional](fase-9-observabilidad.md) con trazas por llamada de GRC y Report, métricas de skills y resultados por versión del clasificador.

- Se añadió el [piloto de clasificación documental](fase-8-entrenamiento-documental.md) con datos sintéticos, entrenamiento reproducible y evaluación frente a reglas y centroides. El modelo permanece desactivado.

- Se añadió la [capa de inferencia documental opcional](fase-7-deep-learning.md) con verificación de pesos locales y el comando `classify-document`. Permanece desactivada por defecto.

- Se separaron [LLM, embeddings y RAG](fase-6-intelligence.md) con compatibilidad para el cliente anterior y los índices locales del MVP.

- Se reorganizaron los [servicios del caso Blue Team](fase-5-caso-blue-team.md) y se conservaron las rutas públicas utilizadas por la CLI y Streamlit.

- Se separaron los [servicios de informes y sesiones](fase-4-servicios-sesiones.md). Los cuatro historiales usan almacenamiento JSON con escritura atómica y migración que conserva los archivos originales.

- GRC y Report integran [resumen y conteo documental](fase-3-skills-documentales.md) con referencias al detalle del informe y permisos independientes.

- Se añadió el [catálogo de skills y permisos](fase-2-registro-permisos.md) con conteo documental para GRC y Report. El grafo permanece sin cambios.

- Se incorporaron [contratos de agentes y skills](fase-1-contratos-core.md) en `src/core/`. El grafo usa la firma común de agente sin modificar las rutas ni el estado del MVP.

## [0.2.0] - Estructura Inicial v2.0
- Generado árbol de directorios modular compatible con perfiles `full` y `lite`.
- Integrado módulo transversal `AegisDoc` y cliente híbrido controlado `llm_client.py`.
