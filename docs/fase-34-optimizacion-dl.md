# Fase 34 · Optimización básica de Deep Learning

Base `0593391`. Esta fase reduce trabajo repetido en CPU. Conserva modelos, umbrales, permisos, perfiles, formatos de resultados y configuración del MVP. Los pilotos continúan desactivados por defecto. No se añadieron dependencias.

## Cambios

- [E5](../src/intelligence/embeddings/e5.py) protege la consulta y carga de su única sesión en caché con un bloqueo por proceso. Cuatro hilos que solicitan la misma carpeta en el arranque comparten una instancia. La ejecución de ONNX queda fuera del bloqueo. Si la carga falla se permite reintentar.
- [AI Safety](../src/skills/ai_safety/risk_dl.py) y [Red Team](../src/skills/red_team/report_quality.py) reutilizan los tokens de la comprobación de longitud. Se mantiene la interfaz `encode(text, passage=...)` para embeddings y RAG. Al alcanzar 512 tokens, AI Safety señala el límite y Red Team omite la inferencia de esa fila.
- Red Team reutiliza la decisión de cada recomendación idéntica dentro del informe, conservando posiciones, mayúsculas y espacios. El límite sigue en 32 filas.
- [Blue Team](../src/skills/blue_team/log_anomaly.py) calcula una vez el error por vector idéntico y restaura la secuencia de hasta 50 ventanas. Dos ventanas iguales siguen contando como dos observaciones.

Las tablas de reutilización son locales a la llamada. No persisten textos, vectores ni decisiones entre usuarios o sesiones. Las mediciones de fase 33 siguen contabilizando llamadas completas.

## Medición de rendimiento

Desde la raíz con el entorno del MVP, NumPy, ONNX Runtime, tokenizers y los pesos locales de E5 preparados, ejecutar

```sh
python -m scripts.benchmark_dl
```

El [microbenchmark](../scripts/benchmark_dl.py) ejecuta las skills directamente con entradas sintéticas. Comprueba estabilidad del resultado y falla si el modelo está indisponible. El [informe JSON](evaluaciones/optimizacion-fase34.json) conserva la primera llamada, la mediana y el percentil 95 de 20 repeticiones posteriores y la huella de la salida. Se usó el mismo script antes y después de los cambios, en procesos nuevos. AI Safety carga E5 primero y Red Team reutiliza esa sesión.

| Carga | Windows antes → después (ms) | Kali WSL antes → después (ms) |
|---|---:|---:|
| AI Safety, frase corta | 2,6587 → 3,0250 | 3,2225 → 3,3350 |
| Red Team, 8 textos distintos | 23,9562 → 22,4692 | 20,2722 → 18,7535 |
| Red Team, 8 filas con 2 textos distintos | 25,9104 → 6,6364 | 25,9761 → 7,1751 |
| Blue Team, 50 ventanas distintas | 1,2201 → 0,8171 | 0,6161 → 0,7832 |
| Blue Team, 50 ventanas iguales | 0,8935 → 0,0275 | 0,6002 → 0,0229 |

Las medianas bajaron entre 72,4 % y 74,4 % con recomendaciones repetidas y entre 96,2 % y 96,9 % con ventanas idénticas. Son casos de alta repetición. La mejora depende de la proporción de duplicados en cada lote.

AI Safety tardó un 13,8 % más en Windows y un 3,5 % más en WSL para la frase corta. Con ventanas distintas Blue Team tardó un 27,1 % más en WSL y un 33,0 % menos en Windows. El agrupamiento añade trabajo cuando todas las entradas son distintas. Una serie por entorno, sin control de frecuencia de CPU ni carga de fondo, no permite atribuir todas las diferencias al código. Tampoco mide el flujo completo de la aplicación. Conviene repetir las mediciones en Canaima con lotes representativos antes de estimar el rendimiento operativo.

## Compatibilidad y pruebas

Las huellas de las cinco salidas coincidieron antes y después en cada sistema. Windows con Python 3.12.10 y Kali Linux bajo WSL con Python 3.14.7 reprodujeron las 452 decisiones de fase 32 y registraron una inferencia por piloto sin respaldo en la demo de fase 33.

```sh
python -m pytest -q tests/deep_learning/test_dl_optimization.py tests/deep_learning/test_dl_observability.py tests/deep_learning/test_evaluate_pilots.py
python -m scripts.evaluate_pilots
python -m scripts.check_dl_observability
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase34.xml
python -m scripts.verify_delivery outputs/quality/phase34.xml
```

En Windows pasaron 578 pruebas y se omitieron 3 por falta de muestras opcionales ELF, AD1 y VMEM. La verificación de entrega compiló los perfiles lite y full con memoria local accesible y sin proveedor LLM válido. Ruff, pip check y git diff --check pasaron.

En WSL pasaron las 19 pruebas específicas de las fases 32 a 34. Las cinco nuevas comprueban carga simultánea, reintento, reutilización de tokens, orden de resultados y aislamiento entre llamadas. La suite completa en Linux y la validación nativa de Canaima quedan pendientes.
