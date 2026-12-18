# Fase 0.1 · Estabilización del MVP

18 de diciembre de 2026 · `feat/skills-and-dl-mvp` · Base `906c409` más cambios locales de estabilización.

## Resultado

| Corte | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo | Salida |
|---|---:|---:|---:|---:|---:|---:|
| [Fase 0](fase-0-linea-base.md), segunda ejecución | 194 | 176 | 15 | 3 | 50,57 s | 1 |
| Correcciones y nueva regresión de privacidad | 195 | 192 | 0 | 3 | 51,08 s | 0 |
| Ampliación a lite antes de incluir keep_alive en la expectativa | 196 | 192 | 1 | 3 | 51,30 s | 1 |
| Verificación final | 196 | 193 | 0 | 3 | 51,59 s | 0 |

Las 176 pruebas aprobadas de la fase 0 conservan su resultado. Tres identificadores fallidos cambiaron al actualizar los recorridos y parametrizar el cliente. El aumento neto de dos pruebas procede del caso nuevo de privacidad y del perfil lite.

| Identificador anterior | Sustitución |
|---|---|
| `test_default_ollama_receives_redacted_text_and_full_settings` | `test_default_ollama_redacts_text_and_caps_context[default]` y `[lite]` |
| `test_cli_and_ui_questions` | `test_cli_question_and_ui_report` |
| `test_streamlit_scenario_audit_filters_and_downloads` | `test_streamlit_aegis_profile_redaction_download_and_reset` |

## Clasificación de los 15 fallos

La causa inmediata fue una expectativa o simulación antigua en 13 casos y una alteración del texto por el MVP en dos. Al actualizar los controles de interfaz se reprodujo además un defecto de estado que quedaba oculto detrás de dos de los 13 casos. No se cuentan dos veces.

| Módulo y casos | Diagnóstico | Cambio y comprobación |
|---|---|---|
| Blue Team · 2 de contenido | Error real. AegisDoc clasificaba «HTTP GET» como persona. Se perdía el método y se rompía la asociación con el flujo del informe. | En `src/privacy/aegisdoc.py` se exceptúa la combinación exacta de HTTP, método reconocido y sufijo de estado. Las dos pruebas originales de contenido siguen intactas. Una nueva prueba conserva GET y POST y anonimiza un nombre adyacente. |
| Blue Team · 5 de descargas | Los dobles de Streamlit rechazaban el argumento de presentación `width`. | Reenvían los argumentos opcionales al botón real. Se mantienen las validaciones de contenido, vista previa y diagnóstico. |
| LangGraph · 3 de ejecución | Las pruebas aún esperaban el nodo combinado, cinco llamadas y el identificador anterior de AI Safety. | Se comprueban Aegis, AI Safety y GRC por separado, las seis llamadas en el escenario de prueba y `ais-sensitive-context`. Se conservan las verificaciones de concurrencia 1, 3 y 2, privacidad, estado e informe. |
| LangGraph · 1 de inferencia fallida | El escenario genera seis errores tras separar responsabilidades. | Se comprueban los seis mensajes por agente, además de la estabilidad entre ejecuciones y la ausencia del detalle interno. |
| Streamlit · 1 de escenarios | Los controles de escenarios y filtros ya no existen en la aplicación actual. | El recorrido nuevo verifica selección de perfil, anonimización, descarga disponible y limpieza. Los escenarios se siguen probando en el grafo y la CLI. No se restauró la antigua vista de filtros. |
| Cliente LLM · 1 | La prueba confundía el máximo del perfil full (16384) con el límite de la petición local (8192). | Se conserva la política del cliente y se comprueban la petición simulada predeterminada y la de lite (4096 y `keep_alive=0`), incluida la redacción del correo. |
| Interfaz de informes · 2 | Los controles y la clave de sesión cambiaron. Tras actualizar las pruebas quedó visible el informe anterior al cambiar de activo o fallar la regeneración. | En `src/ui/red_team.py` se invalida el informe al cambiar el alcance o activo y antes de regenerar. La prueba conserva la pregunta por CLI y verifica el documento descargable en la UI, donde ya no existe el campo anterior de preguntas. No se prueba una conversación con un modelo real. |

## Evidencia y límites

Las dos pruebas de informes actualizadas se ejecutaron también sobre el código original sin las correcciones de producción. Ambas fallaron porque `red_report_bundle` seguía presente. Con el cambio se verifica que desaparecen tanto los datos de sesión del informe como la descarga anterior. Una recarga sin cambios mantiene el informe.

Se usaron copias independientes de `git archive` del commit base con los siete archivos modificados superpuestos, sin el archivo local de entorno. Python 3.12.10, pytest 9.2.0 y dependencias de la fase 0. Las pruebas de interfaz modificadas utilizan directorios temporales para aislar las sesiones.

Para repetir sobre los cambios locales, desde la raíz de la rama y antes de confirmar los cambios:

```powershell
$python = (Resolve-Path ../.venv/Scripts/python.exe).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
git archive --format=zip -o "$root/base.zip" 906c409
Expand-Archive "$root/base.zip" "$root/mvp"
git diff --name-only 906c409 -- src tests | ForEach-Object {
    Copy-Item -LiteralPath $_ -Destination (Join-Path "$root/mvp" $_)
}
$previousUtf8 = $env:PYTHONUTF8
Push-Location "$root/mvp"
try {
    $env:PYTHONUTF8 = '1'
    & $python -m pytest -q -ra --tb=short --junitxml=../final.xml
} finally {
    $env:PYTHONUTF8 = $previousUtf8
    Pop-Location
}
```

Las omisiones siguen siendo las tres pruebas opcionales que dependen de `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. El resultado no certifica esas muestras ni proveedores externos. No se inició la fase 1.
