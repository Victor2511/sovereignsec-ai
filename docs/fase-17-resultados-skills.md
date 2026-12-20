# Fase 17. Resultados de skills en CLI y Streamlit

La base de comparación es el commit `fd06e52` de la fase 16, con 402 pruebas aprobadas y tres omitidas. Se mantienen los siete agentes, las nueve skills, los permisos, el contrato de estado y los perfiles `lite` y `full`.

## Cómo consultar un resultado

```powershell
python -m src.main run --profile lite
python -m src.main run --profile full --skills
python -m src.main run --profile lite --skills json > skills.json
```

Cada comando ejecuta el flujo una vez. El primero mantiene la salida Markdown habitual. El segundo añade al final una sección de resultados con el agente, la skill y el estado. El tercero emite únicamente el informe JSON por la salida estándar. Guarda el archivo en UTF-8. En PowerShell con redirección a UTF-16, utiliza `| Set-Content -Encoding utf8 skills.json` en lugar de `> skills.json`.

En Streamlit, abre **Resultados de skills** después de ejecutar Aegis, AI Safety o la consolidación GRC. Cada panel muestra los resultados propios de la vista, ofrece el detalle estructurado y permite descargar un JSON. Las vistas directas conservan sus recorridos originales.

En **GRC Líder → Consultar resultados de skills de otra ejecución**, abre el archivo de la CLI para consultar las once asignaciones del grafo, incluidas Blue Team, Cloud Sec, Red Team y Report. Se admite JSON UTF-8 con o sin BOM de hasta 2 MiB. La lectura no ejecuta agentes ni incorpora datos al historial o a la consolidación. Si existe `workflow_last_state` en memoria, GRC también lo muestra por separado. El visor no inicia el grafo completo.

## Qué se muestra

| Agente | Skill | Interpretación |
|---|---|---|
| Aegis | `aegis.redaction_summary` | Sustituciones por categoría en el documento procesado. |
| AI Safety | `ai_safety.risk_classification` | Recuentos de reglas y severidad máxima. |
| Blue Team | `blue_team.evidence_timeline` | Fechas ordenadas, ausencias, errores de fecha y falta de zona. Se avisa si se limitaron los datos a los primeros 1.000 registros. |
| Cloud Sec | `cloud_sec.control_mapping` | Referencias sugeridas que requieren revisión humana. |
| Red Team | `red_team.report_validation` | Campos documentales presentes y faltantes. Un responsable ausente significa que la fila no lo identifica. |
| GRC | `grc.evidence_coverage` | Controles con evidencia registrada, pendientes y hallazgos sin referencia. |
| Report | `report.validate_references` | Identificadores y referencias ausentes o repetidos por posición. |
| GRC y Report | `shared.summarize` | Hasta tres títulos priorizados de cada agente. |
| GRC y Report | `shared.word_count` | Palabras en los títulos de cada agente. |

## Contrato de intercambio v1

`src/services/skill_results.py` adapta únicamente claves conocidas de `artifacts`. La presentación no vuelve a invocar las skills. Las descripciones de privacidad se comparten desde `src/services/privacy_summary.py` y se conserva la ruta anterior de la interfaz. `src/ui/skill_results.py` concentra la consulta, la importación y la descarga.

El objeto incluye `version`, `profile` y una lista `results`. Cada fila identifica `agent`, `skill_id`, `status` y `output`. La combinación de agente y skill es única. Una ejecución completa ofrece once filas y una vista directa exporta únicamente las suyas. Las posiciones de filas y eventos empiezan en uno.

| Estado | Significado |
|---|---|
| `ok` | Resultado disponible. Un control sin evidencia también es información útil. |
| `empty` | Ejecución válida sin datos. El resultado tipado conserva sus ceros. |
| `skipped` | No hay artefacto. Puede deberse a permisos, a un recorrido parcial o a un historial antiguo. |
| `error` | Artefacto incompatible. Se excluye su contenido y se mantienen las demás filas. |

Cuando un resumen se ejecuta sin títulos, se guarda una marca auxiliar `grc_summary_empty` o `report_summary_empty`. La siguiente ejecución la limpia antes de comprobar permisos. En historiales antiguos la ausencia de un resumen no permite reconstruir su causa. Los errores que impiden completar el grafo siguen el manejo de errores de la CLI.

Los archivos se validan según su versión, asignaciones y tipos de salida. Un archivo incompatible se rechaza completo. Validar el formato no acredita la autenticidad del origen. La exportación excluye la conversación, las entradas originales, el informe Markdown, las respuestas del LLM y los artefactos ajenos. Puede contener títulos saneados, referencias y fechas. Revisa estos datos antes de compartirlos.

## Verificación

```powershell
python -m pytest -q tests/integration/test_skill_results.py
python -m pytest -q -ra --tb=short
python -m pip check
git diff --check
```

Se probaron ambos perfiles con entradas sintéticas, el Markdown original, el JSON desde un subproceso, la lectura en Streamlit mediante AppTest, la reapertura de GRC, los paneles locales y el rechazo de asignaciones o versiones incompatibles. El visor se probó con una carga simulada. No se usaron proveedores externos reales.

**420 pruebas aprobadas, 0 fallos y 3 omisiones en 67,70 s.** Se añadieron 18 pruebas a las 405 de la fase 16. La comprobación de dependencias y la revisión de espacios de Git terminaron sin errores.

Las tres pruebas omitidas requieren `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. La fase 18 queda pendiente.
