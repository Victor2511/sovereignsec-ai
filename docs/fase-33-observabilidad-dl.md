# Fase 33 · Observabilidad local de Deep Learning

Base `8ac0c9a`. La fase amplía la [auditoría local](fase-18-observabilidad-avanzada.md) del clasificador documental y los pilotos AI Safety, Blue Team y Red Team. Los perfiles, permisos, pesos, resultados de agentes y configuración conservan sus valores. La captura sigue apagada por defecto.

## Demostración sin configurar la aplicación

Desde la raíz del proyecto con el entorno del MVP y E5 local de la fase 26, ejecutar

```sh
python -m scripts.check_dl_observability
```

La [demo](../scripts/check_dl_observability.py) crea una configuración y un registro temporales, ejecuta una entrada sintética por piloto a través del ejecutor y presenta versión, inferencias, respaldos y duración. Se limpia al salir. La demo requiere los pesos de E5 en `outputs/phase25/model/` o `E5_MODEL_DIR`. Si faltan, la demo muestra los respaldos y devuelve un código distinto de cero. El MVP sigue pudiendo trabajar con sus reglas.

## Uso en la aplicación

1. Establecer `document_audit: true` en [logging.yaml](../config/logging.yaml) y reiniciar. Esto activa la auditoría general de fase 18. Habilitar por separado en [skills.yaml](../config/skills.yaml) solo los pilotos que se desee probar. La auditoría por sí sola no activa modelos.
2. Ejecutar el flujo del agente desde CLI o Streamlit. Las comprobaciones directas de la fase 32 omiten el ejecutor y no generan estas trazas.
3. Consultar el resumen local en JSON desde la raíz del proyecto.

```sh
python -m src.observability.metrics --dl
python -m src.observability.metrics --dl --recent 5
python -m src.observability.metrics --dl --trace ID_DE_TRAZA
```

Sustituir `ID_DE_TRAZA` por uno de los identificadores de 32 caracteres de la consulta anterior. Sin `--dl` se mantiene el resumen general. Para detener la captura, restaurar `document_audit: false`, desactivar las skills de prueba y reiniciar. Los datos conservados siguen siendo consultables.

## Interpretación de las métricas

El [ejecutor](../src/skills/executor.py) comunica el resultado tipado al finalizar la llamada autorizada. La [proyección](../src/observability/deep_learning.py) reduce el resultado del piloto a tres indicadores booleanos. El registro existente añade la versión declarada por la skill, incluso si el modelo no estuvo disponible. La presencia de una versión por sí sola no acredita inferencia.

El [lector](../src/observability/metrics.py) agrupa por operación, agente, perfil y versión. Cada unidad corresponde a una llamada, aunque el lote incluya varias filas o ventanas.

| Campo del grupo | Interpretación |
|---|---|
| `calls`, `statuses`, `failures` | Total de llamadas, estados y fallos según fase 18. Un respaldo queda como `degraded`. Una denegación conserva `denied`. |
| `mean_ms`, `p95_ms` | Media y percentil 95 de todas las llamadas del grupo. |
| `dl.inferred` | Llamadas con al menos una inferencia, incluidas las abstenciones del modelo. |
| `dl.inferred_p95_ms` | Percentil 95 de la duración de esas llamadas completas, incluida la carga inicial si la hubo. Sin inferencias queda en `null`. |
| `dl.limited` | Entradas truncadas o limitadas por tamaño. Pueden coexistir con inferencia. |
| `dl.no_input` | Sin entrada procesable ni limitación en los pilotos. Para el clasificador incluye `invalid_input`. |
| `dl.attempted` | Llamadas de pilotos que informaron inferencia o respaldo, contadas una vez. |
| `dl.fallback`, `dl.fallback_rate` | Llamadas con respaldo total o parcial y su proporción sobre intentos. Sin intentos la tasa es `null`. |
| `dl.unclassified` | Llamadas de pilotos finalizadas sin metadatos, por ejemplo registros históricos. |

En un lote de Red Team con procesamiento parcial pueden coincidir inferencia y respaldo. Las excepciones sin resultado y las denegaciones se revisan en `statuses` y no entran en el denominador. El clasificador documental conserva sus estados propios, con intentos y respaldos en `null`. Los contadores de almacenamiento de la raíz del JSON son globales, incluso al filtrar.

## Privacidad y compatibilidad

Se reutilizan la rotación, el bloqueo y la retención de `outputs/observability/document.jsonl`. Los eventos de los pilotos no guardan entradas, etiquetas, puntuaciones, posiciones, versiones de documentos ni mensajes de excepción. La captura no envía telemetría externa. Los registros antiguos siguen siendo legibles. Los eventos ajenos a los pilotos conservan su formato. El filtro no carga pesos.

La observabilidad mide ejecución y disponibilidad. Para medir aciertos y errores se mantiene la [evaluación de fase 32](fase-32-evaluacion-pilotos.md).

## Verificación

```sh
python -m pytest -q tests/deep_learning/test_dl_observability.py tests/integration/test_observability.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase33.xml
python -m scripts.verify_delivery outputs/quality/phase33.xml
python -m scripts.evaluate_pilots
```

En Windows con Python 3.12.10 pasaron 573 pruebas. Se omitieron 3 por falta de muestras opcionales ELF, AD1 y VMEM. La verificación de entrega compiló los perfiles lite y full con memoria local accesible y sin proveedor LLM válido. Con E5 ausente, la demo indicó respaldo para AI Safety y Red Team, inferencia para Blue Team y código de salida 1.

Las 30 pruebas específicas de observabilidad pasaron en Windows. Los tres pilotos reprodujeron las 452 decisiones de fase 32. Ruff, pip check y git diff --check pasaron.

En Kali Linux bajo WSL con Python 3.14.7 pasaron las siete pruebas nuevas. Tanto en Windows como en WSL, la demo produjo tres llamadas con inferencia y ningún respaldo. La primera llamada de AI Safety cargó E5 y Red Team reutilizó el mismo codificador. Las duraciones de una sola ejecución no permiten comparar rendimiento. Quedan pendientes la suite completa en Linux y la validación nativa en Canaima.
