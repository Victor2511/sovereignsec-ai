# Fase 9 · Observabilidad documental

> La [fase 18](fase-18-observabilidad-avanzada.md) actualiza la correlación de trazas, la coordinación entre procesos, los límites de almacenamiento y las consultas. Aquí se conserva el diseño original.

Base `7e2c333` en `feat/skills-and-dl-mvp`. El plan agrupa el cierre en las etapas 9 y 10. Esta entrega cubre métricas, trazas y auditoría del flujo documental. Se mantienen las rutas públicas y los adaptadores de compatibilidad. Queda pendiente revisar sus consumidores en la fase 10.

## Activación y reversión

En [config/logging.yaml](../config/logging.yaml), cambiar `document_audit: false` a `document_audit: true` y reiniciar los procesos que ejecutan el MVP. La configuración se lee una vez por proceso. Con el archivo ausente, ilegible o sin el booleano de activación, la captura permanece apagada. La opción es independiente de la activación del clasificador.

Ejecutar una operación documental y consultar el resumen desde la raíz del proyecto con el entorno virtual activo.

```powershell
python -m src.observability.metrics
```

Para detener la captura, restaurar `false` y reiniciar. El resumen sigue leyendo los registros históricos. El comando de consulta no activa el modelo ni ejecuta un agente.

## Flujo y datos

```mermaid
flowchart LR
    A[GRC o Report] --> S[SkillExecutor]
    A --> T[Traza del agente]
    S --> T
    C[DocumentClassifier.classify] --> U[Traza de clasificación]
    T --> J[Auditoría JSONL local]
    U --> J
    J --> M[Resumen de métricas]
```

- [tracing.py](../src/observability/tracing.py) asigna un identificador aleatorio por invocación y lo comparte con las llamadas anidadas mediante ContextVar. GRC y Report tienen trazas separadas. El alcance es la llamada individual, incluso cuando ambos intervienen en un mismo flujo. El tiempo del agente incluye sus skills.
- [audit_log.py](../src/observability/audit_log.py) registra el instante de cierre en milisegundos Unix, identificador de traza, operación, agente, perfil, estado, versión configurada y duración. El esquema excluye textos, etiquetas predichas, puntuaciones, evidencias, identificadores de sesión y mensajes de excepción. Las skills desconocidas se agrupan como `unknown_skill`. Usar versiones técnicas sin datos personales.
- [metrics.py](../src/observability/metrics.py) agrupa por operación, agente, perfil y versión. Devuelve llamadas, recuentos por estado, fallos, duración media y percentil 95 por rango más próximo en milisegundos. Las líneas inválidas se cuentan por separado y se excluyen del cálculo.

`failures` reúne excepciones y errores de inferencia, configuración, dependencias o modelo. `degraded` indica que el agente devolvió un resultado con nuevos errores en el estado. Las denegaciones de permisos, las entradas inválidas y la desactivación quedan en contadores separados. Solo se registran intentos que llegan al ejecutor de skills o a `classify`. Consultar el estado del modelo por CLI no constituye una clasificación.

## Límites operativos

La captura escribe en `outputs/observability/document.jsonl`, fuera de Git. El bloqueo protege los hilos de un proceso. Si se usan varios procesos sobre el mismo archivo, la escritura y el límite de tamaño carecen de coordinación entre procesos. El registro es diagnóstico y puede perder eventos ante errores de escritura. La operación conserva su salida o excepción original.

El límite local es de 5 MiB. `at_capacity` avisa cuando quedan 512 bytes o menos. Los eventos que excederían el límite se descartan. Pausar los procesos y archivar el archivo en una ubicación con acceso restringido antes de reanudar. No hay rotación automática ni envío externo.

## Verificación

| Ejecución | Aprobadas | Omitidas | Fallos |
|---|---:|---:|---:|
| Fase 8 | 309 | 3 | 0 |
| [Pruebas nuevas](../tests/integration/test_observability.py) | 10 | 0 | 0 |
| Fase 9 completa, 53,60 s | 319 | 3 | 0 |

La ejecución completa usó una exportación aislada del commit base con código, configuración y pruebas superpuestos y comprobados por hash. Los informes JUnit conservaron el estado de los 312 casos previos. Las tres omisiones siguen dependiendo de las muestras externas `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

Se verificaron la equivalencia de salidas de GRC y Report en ambos perfiles con y sin captura, el aislamiento de 20 trazas concurrentes, las denegaciones, los errores, la exclusión de contenido, el registro lleno o inaccesible y las líneas inválidas. La CLI del proyecto devolvió `disabled` en full y `profile_disabled` en lite.

Con la auditoría activa en un directorio temporal y los pesos aislados de la [fase 8](fase-8-entrenamiento-documental.md), las 48 etiquetas coincidieron con las anteriores y las puntuaciones difirieron en menos de 0,000001. Hubo 48 llamadas `ok` de `synthetic-v1`, con media de 1,048 ms y p95 de 1,145 ms antes de la escritura de auditoría. Son medidas locales de ejecución. El modelo conserva 40 aciertos de 48 y F1 macro de 0,832. Sigue desactivado en el MVP.

```powershell
python -m pytest tests/integration/test_observability.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase9.xml
python -m src.main classify-document --profile full
python -m src.main classify-document --profile lite
```
