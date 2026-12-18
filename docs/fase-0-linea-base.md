# Fase 0 · Línea base de SovereignSec AI

**18 de diciembre de 2026** · Rama `feat/skills-and-dl-mvp` · Commit `906c409438dcd0fbde6168dc6c91cb5f9d198cca`

**Estado previo a la migración: suite con fallos.** El árbol de trabajo estaba limpio. Se ejecutó pytest sin filtros en dos exportaciones independientes del mismo commit. No se modificaron las pruebas, el código, la configuración ni las sesiones del espacio de trabajo.

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo de pytest | Salida |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 194 | 176 | 15 | 3 | 60,52 s | 1 |
| 2 | 194 | 176 | 15 | 3 | 50,57 s | 1 |

## Referencia funcional

- La entrada CLI está en `src/main.py` y la interfaz Streamlit en `src/ui/app.py`. Hay vistas que invocan directamente funciones de dominio.
- En `src/graph/workflow.py`, LangGraph coordina preparación, Aegis, cuatro agentes de dominio (Red Team, Blue Team, Cloud Security y AI Safety), GRC e informe. El perfil `lite` es secuencial y `full` permite lotes de hasta tres agentes según `config/profiles.yaml`. Son valores configurados. Las pruebas de concurrencia se interrumpieron antes de medirlos.
- El MVP comparte `SecurityState`, usa ChromaDB y dispone de un cliente LLM. La suite incluye simulaciones de inferencia y pruebas de Streamlit. Estos resultados no certifican un proveedor real, la GPU ni el rendimiento en producción.
- El inventario Git contiene 104 archivos, incluidos 68 en `src/`, 14 módulos de pruebas y 10 archivos de ejemplo. La exportación incluye `data/ai_safety_sessions.json` porque está versionado. Excluye el `.env` local, las demás sesiones locales y las cachés no versionadas.

## Entorno y reproducción

Windows 11 (compilación 26300), Python 3.12.10 y pytest 9.2.0 del entorno virtual hermano `../.venv`. El Python global 3.14.6 carecía de pytest. No se instalaron paquetes. `pip check` informó que no había requisitos rotos.

Versiones observadas: LangGraph 1.2.25, LangSmith 0.16.10, Streamlit 1.68.0, ChromaDB 1.5.9, Pydantic 2.14.4 y HTTPX 0.29.0. Son referencias del entorno, no un bloqueo completo de dependencias.

Desde la raíz en PowerShell, con el mismo entorno virtual y sin definir variables de muestras externas:

```powershell
$python = (Resolve-Path ../.venv/Scripts/python.exe).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
git archive --format=zip -o "$root/base.zip" 906c409438dcd0fbde6168dc6c91cb5f9d198cca
Expand-Archive -LiteralPath "$root/base.zip" -DestinationPath "$root/mvp"
Push-Location "$root/mvp"
$previousUtf8 = $env:PYTHONUTF8
try {
    $env:PYTHONUTF8 = '1'
    & $python -m pytest -q -ra --tb=short --junitxml=../baseline.xml
    $result = $LASTEXITCODE
} finally {
    $env:PYTHONUTF8 = $previousUtf8
    Pop-Location
}
Write-Output "Resultado de pytest: $result. Informe local: $root/baseline.xml"
```

## Resultados por módulo de la segunda ejecución

| Módulo en tests/ | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| `test_aegisdoc.py` | 5 | 0 | 0 |
| `test_blue_team_case.py` | 48 | 7 | 0 |
| `test_chroma_store.py` | 9 | 0 | 0 |
| `test_dfir_native.py` | 7 | 0 | 0 |
| `test_elf_forensics.py` | 3 | 0 | 1 |
| `test_endpoint_image.py` | 3 | 0 | 1 |
| `test_llm_client.py` | 8 | 1 | 0 |
| `test_memory_review.py` | 2 | 0 | 1 |
| `test_pcap_ingestor.py` | 8 | 0 | 0 |
| `test_red_team_audit.py` | 41 | 2 | 0 |
| `test_sandbox_runner.py` | 12 | 0 | 0 |
| `test_state_and_profiles.py` | 6 | 0 | 0 |
| `test_tools_and_agents.py` | 22 | 0 | 0 |
| `test_workflow_smoke.py` | 2 | 5 | 0 |

## Discrepancias observadas antes de la migración

| Casos | Observación | Qué confirmar antes de corregir |
|---:|---|---|
| 3 | En los tres perfiles parametrizados del grafo se exige el nodo antiguo `ai_safety_grc`. El grafo actual separa `ai_safety` y `grc` e incluye `aegis`. | Acordar la topología vigente y volver a comprobar las aserciones posteriores, incluida la concurrencia. |
| 1 | Al simular inferencia no disponible, el estado contiene seis errores y la prueba espera cinco. | Revisar el contrato de errores por agente antes de cambiar el recuento esperado. |
| 1 | El cliente Ollama simulado envía `num_ctx=8192` y la prueba espera 16384. | Determinar el perfil y el valor por defecto previstos. |
| 5 | Las pruebas de descarga en Streamlit usan una función sustituta que rechaza el argumento `width`. | Verificar la firma de la simulación. Estos fallos no demuestran que falle la descarga real. |
| 3 | Las pruebas de interfaz no encuentran las claves `scenario`, `red_notes` y `red_paste`. | Revisar navegación y estado de la vista antes de atribuirlo a la aplicación. |
| 2 | Fallan comprobaciones de contenido de informes y respuestas a preguntas compuestas en español en `test_blue_team_case.py`, líneas 397 y 466. | Comparar el resultado con el contrato funcional. El origen queda pendiente. |

Las tres omisiones corresponden a datos externos opcionales no configurados. Las variables son `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. No se contabilizan como aprobadas.

## Casos de referencia para comparar cambios

Identificadores de la segunda ejecución. El resumen de la primera confirmó los mismos totales. La comparación futura debe hacerse por identificador, no solo por cantidad.

```text
FAILED tests/test_blue_team_case.py::test_pcap_only_http_artifacts_populate_report_and_detection
FAILED tests/test_blue_team_case.py::test_spanish_compound_questions_route_before_the_named_artifact
FAILED tests/test_blue_team_case.py::test_streamlit_active_case_report_download_and_preview[sources0]
FAILED tests/test_blue_team_case.py::test_streamlit_active_case_report_download_and_preview[sources1]
FAILED tests/test_blue_team_case.py::test_streamlit_active_case_report_download_and_preview[sources2]
FAILED tests/test_blue_team_case.py::test_streamlit_active_case_report_download_and_preview[sources3]
FAILED tests/test_blue_team_case.py::test_streamlit_keeps_memory_diagnostic_in_download_with_zero_observations
SKIPPED tests/test_elf_forensics.py::test_real_linux_sample_when_supplied
SKIPPED tests/test_endpoint_image.py::test_real_endpoint_image_when_available
FAILED tests/test_llm_client.py::test_default_ollama_receives_redacted_text_and_full_settings
SKIPPED tests/test_memory_review.py::test_real_memory_review
FAILED tests/test_red_team_audit.py::test_streamlit_red_review_and_change_of_target
FAILED tests/test_red_team_audit.py::test_cli_and_ui_questions
FAILED tests/test_workflow_smoke.py::test_compiles_and_runs_complete_graph[lite-1-None]
FAILED tests/test_workflow_smoke.py::test_compiles_and_runs_complete_graph[full-3-None]
FAILED tests/test_workflow_smoke.py::test_compiles_and_runs_complete_graph[full-2-2]
FAILED tests/test_workflow_smoke.py::test_full_graph_keeps_deterministic_findings_when_inference_fails
FAILED tests/test_workflow_smoke.py::test_streamlit_scenario_audit_filters_and_downloads
```

## Criterio para comenzar la migración

Conservar este registro como evidencia histórica. Resolver o aceptar explícitamente las discrepancias en un cambio separado de la arquitectura. Repetir la suite en el mismo entorno y registrar la nueva referencia antes de introducir skills. Investigar todo fallo nuevo, omisión nueva o prueba desaparecida, incluso si otra prueba se recupera. Los tiempos de estas dos ejecuciones no constituyen una prueba de rendimiento.
