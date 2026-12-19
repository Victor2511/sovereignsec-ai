# Fase 18 · Observabilidad avanzada

La referencia es el commit `c3b4b9c` de la fase 17, con 420 pruebas aprobadas y tres omisiones. Esta fase amplía la auditoría local de la [fase 9](fase-9-observabilidad.md). Se conservan los comandos del MVP, el estado del grafo, la presentación de resultados de skills y el formato JSONL anterior.

## Activación y consulta

La captura se entrega desactivada. Para activarla cambia únicamente `document_audit` a `true` en [config/logging.yaml](../config/logging.yaml) y reinicia los procesos del MVP. Para detenerla restaura `false` y reinicia. Los archivos existentes siguen disponibles para consulta. Todos los procesos locales que compartan el registro deben usar la misma configuración.

```yaml
document_audit: false
audit_max_bytes: 5242880
audit_backups: 3
```

El tamaño admite de 1 byte a 50 MiB por archivo y la retención admite de 0 a 10 copias. El valor cero de copias conserva solo el archivo activo. La configuración ausente, ilegible o con tipos o límites inválidos deja apagada la captura.

Después de una ejecución con la auditoría habilitada, desde PowerShell se pueden consultar los totales y seleccionar la última traza disponible.

```powershell
python -m src.observability.metrics
$informe = python -m src.observability.metrics --recent 5 | ConvertFrom-Json
$informe.recent
if ($informe.recent) {
    python -m src.observability.metrics --trace $informe.recent[0].trace_id
}
```

`--recent` lista hasta 100 trazas distintas según la última aparición de cada una en el registro. `--trace` filtra los grupos y devuelve los eventos conservados de esa traza, en orden de escritura. Los contadores de almacenamiento y las líneas inválidas son globales incluso al filtrar. Una traza puede estar incompleta por rotación, descartes o una ejecución todavía abierta.

## Cómo interpretar el flujo

```mermaid
flowchart LR
    W[run_workflow] --> A[Agentes]
    A --> S[Skills autorizadas o denegadas]
    W -.-> J[JSONL local]
    A -.-> J
    S -.-> J
    C[Clasificador opcional] -.-> J
    J --> R[Rotación y retención]
    R --> M[Métricas y consulta de trazas]
    T[Contadores persistentes] --> M
```

- [workflow.py](../src/graph/workflow.py) inicia la operación `workflow` después de validar la entrada y resolver el runtime. Mide la preparación, compilación e invocación del grafo. Informa `degraded` si el estado final contiene errores y `error` si se propaga una excepción.
- [tracing.py](../src/observability/tracing.py) utiliza un contexto local por ejecución. El identificador aleatorio `trace_id` agrupa las operaciones, `span_id` identifica una llamada y `parent_span_id` señala su llamada superior. La raíz carece de padre. Cada agente invocado directamente sigue iniciando su propia traza. Los eventos históricos sin los dos campos nuevos se aceptan con valores nulos.
- En las pruebas del flujo completo se registraron 19 eventos por ejecución, uno del grafo, siete de agentes y once de skills. El número varía con permisos, rutas y errores. Los eventos se emiten al finalizar cada operación. Los tiempos de los padres incluyen las llamadas anidadas y las ramas pueden solaparse. Para medir la duración global usa la del grafo.
- [metrics.py](../src/observability/metrics.py) conserva los grupos por operación, agente, perfil y versión, con llamadas, estados, fallos, media y percentil 95 en milisegundos. Las denegaciones y degradaciones se distinguen de los fallos. El lector descarta líneas inválidas y solo comunica su cantidad.

## Retención y pérdidas

[audit_log.py](../src/observability/audit_log.py) coordina hilos y procesos locales con un bloqueo y `filelock`, ya declarado en el proyecto. Al superar el límite se mueve el registro activo a `outputs/observability/document.jsonl.1`. Las copias anteriores avanzan una posición hasta retirar la más antigua. Con los valores predeterminados se conservan hasta 20 MiB de JSONL entre el activo y las tres copias. Una reducción del número de copias se aplica en la próxima rotación. Si una sola línea supera el límite se descarta sin desplazar los eventos guardados.

| Campo | Interpretación |
|---|---|
| `attempted` | Suma de escritos y descartados contabilizados desde que existen los contadores. |
| `written` | Escrituras completadas, incluidas las que ya salieron de la ventana de retención. |
| `dropped` | Eventos que no pudieron registrarse por tamaño, validación o fallo de escritura. |
| `retained` | Líneas válidas presentes en los archivos consultados, incluidas las históricas. |
| `rotations` | Rotaciones completadas. Retirar archivos por política de retención no aumenta los descartes. |
| `active_bytes`, `limit_bytes`, `backups` | Tamaño actual, máximo por archivo y copias configuradas. |
| `at_capacity` | Quedan 512 bytes o menos en el archivo activo. Es un aviso de proximidad a la rotación. |
| `storage_available`, `counters_available` | Disponibilidad de lectura del registro y de sus contadores. Si fallan, los totales pueden estar incompletos. |
| `pending` | Incrementos en memoria de este proceso, ya incluidos en los totales que comunica. |

Los contadores se publican mediante reemplazo de `document.jsonl.stats.json`. Si falla la actualización, el proceso conserva los incrementos y reintenta en la siguiente escritura. Otro proceso no verá los incrementos pendientes. Un cierre abrupto puede perderlos y la escritura del evento y su contador no es una transacción única. La prioridad es conservar el resultado o la excepción original del MVP. El bloqueo de archivo espera hasta medio segundo por intento de escritura. No coordina equipos distintos.

La auditoría excluye documentos, conversaciones, hallazgos, identificadores de sesión, salidas de las skills y mensajes de excepción. Mantén las versiones de modelo libres de datos personales. La consulta no activa modelos ni envía telemetría externa. Los registros, contadores y bloqueos se ubican dentro de `outputs/`, excluido de Git.

## Verificación

```powershell
python -m pytest -q tests/integration/test_observability.py --tb=short
python -m pytest -q -ra --tb=short
python -m pip check
git diff --check
```

**433 pruebas aprobadas, 0 fallos y 3 omisiones en 65,76 s.** La suite suma 436 casos, 13 más que en la fase 17. Las 23 pruebas específicas de observabilidad, la comprobación de dependencias y la revisión de espacios de Git pasaron.

Se usaron archivos temporales y datos sintéticos. Se verificó la equivalencia del resultado con y sin auditoría en lite y full, excluyendo el identificador aleatorio de sesión. También se probaron errores, aislamiento de trazas, procesamiento de registros antiguos, saturación, dos procesos simultáneos y recuperación de contadores. En la prueba de saturación hubo 12 escrituras, 11 rotaciones y un descarte adicional por tamaño. Con dos copias se conservaron tres eventos y con cero copias se conservó uno.

Las tres omisiones siguen asociadas a `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. No se realizaron pruebas de carga en producción. La fase 19 queda pendiente.