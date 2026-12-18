# Fase 5 · Separación del caso Blue Team

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `6b945ead2abc0f3b022e2dcd004a45dae7c2a902`

## Contrato de compatibilidad

[blue_team_case.py](../src/agents/blue_team_case.py) pasa de 2.070 a 32 líneas. Se conserva como punto de entrada para [la CLI](../src/main.py) y [Streamlit](../src/ui/dfir.py). El código de dominio se trasladó al paquete [src/services/blue_team](../src/services/blue_team/). Ambos consumidores mantienen sus importaciones originales.

| Entrada pública | Comportamiento |
|---|---|
| `add_case_evidence` | Incorpora o reemplaza una fuente y aplica los límites existentes. |
| `memory_plugins_for_question` | Conserva la selección según la pregunta y el modo. |
| `answer_case` | Resuelve la pregunta y, cuando procede, delega la ordenación de referencias. Mantiene los argumentos por nombre `mode`, `focus_pid` y `llm`. |
| `render_case_report` | Compone el mismo Markdown con el generador de artefactos existente. |
| `CaseMode` y `CaseAnswer` | Se reexportan desde la fachada. La introspección muestra `src.services.blue_team.models.CaseAnswer` como tipo de retorno, en lugar de su módulo anterior. |

La fachada conserva la resolución de `tool_inventory` al invocar la consulta. Esto permite sustituir el proveedor en la ubicación que ya utilizaban las pruebas. Los servicios reciben las funciones necesarias como argumentos y no necesitan importar la fachada, la CLI ni Streamlit.

## Mapa de responsabilidades

| Módulo dentro de src/services/blue_team | Responsabilidad |
|---|---|
| `models.py` | Modo de consulta y respuesta inmutable con el PID de contexto. |
| `evidence.py` | Colección de fuentes, límites, identificación, referencias y correlación compartida. |
| `intents.py` | Patrones comunes de interpretación de preguntas. |
| `questions.py` | Selección de fuentes y resolución determinista de consultas o solicitudes de informe. |
| `memory.py` | Selección de complementos y consultas sobre observaciones de memoria. |
| `network.py` | Consultas sobre observaciones de red ya procesadas. |
| `samples.py` | Consultas sobre observaciones de muestras y archivos ELF. |
| `ranking.py` | Ordenación opcional de referencias con el cliente existente. Rechaza órdenes incompletos o duplicados y conserva las secciones. |
| `reporting.py` | Composición y formato de las siete secciones del informe forense. |

La composición del informe forense es independiente del servicio de informes de GRC y Report de la [fase 4](fase-4-servicios-sesiones.md). No se modificaron el almacenamiento de sesiones, los perfiles, el grafo, las skills ni los proveedores de inferencia. Las funciones privadas se trasladaron a sus respectivos módulos y no forman parte del contrato de compatibilidad.

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| Fase 4 | 271 | 268 | 0 | 3 | 52,33 s |
| Compatibilidad nueva | 7 | 7 | 0 | 0 | 1,45 s |
| Fase 5 completa | 278 | 275 | 0 | 3 | 51,98 s |

Los 271 identificadores de la fase 4 conservan su resultado según los informes JUnit. Las tres pruebas omitidas siguen requiriendo las muestras opcionales indicadas por `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

- Las [siete pruebas nuevas](../tests/integration/test_case_compatibility.py) cubren la API, el reemplazo de evidencias, la delegación del informe sin inferencia, los límites de la ordenación y la coincidencia de Python con la CLI en los modos auto, field y report.
- Pasaron las ocho pruebas existentes de Streamlit para casos Blue Team mediante AppTest. Incluyen cambio de conversación, historial, foco, vista previa y descarga. No se realizó una prueba manual en navegador.
- En copias separadas del commit base y de la fase 5, se compararon por SHA-256 los resultados serializados de 16 respuestas, cuatro informes y tres salidas de la CLI con datos sintéticos. Las 23 comparaciones coincidieron. Se usaron casos de memoria, red, muestra y combinación de fuentes.
- La comprobación estructural mediante el árbol sintáctico de Python encontró 72 definiciones y asignaciones idénticas. Los tres puntos reorganizados fueron la resolución interna, la respuesta pública y la composición del informe.

La suite completa se ejecutó con el entorno virtual del proyecto en una exportación limpia del commit base con los archivos modificados y nuevos superpuestos. Se verificó su igualdad por hash con la copia de trabajo. Para repetir las pruebas en una copia aislada con el entorno virtual activo:

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest tests/integration/test_case_compatibility.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase5.xml
```

La fase 6 queda pendiente. La ordenación de referencias consume el mismo cliente LLM que en la fase anterior.
