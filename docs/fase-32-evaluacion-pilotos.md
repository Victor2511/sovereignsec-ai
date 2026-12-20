# Fase 32 · Evaluación conjunta de Deep Learning

Base `0bd70f4`. Esta fase evalúa los tres pilotos especializados de las fases 27, 29 y 31. La observabilidad queda para la fase 33 y la optimización básica para la 34. El clasificador documental y el RAG conservan sus evaluaciones independientes.

## Ejecución local

Desde la raíz con el entorno del MVP, NumPy y los pesos de E5 preparados, ejecutar

```sh
python -m scripts.evaluate_pilots
python -m scripts.evaluate_pilots --json
```

La primera orden muestra una comparación breve para la demo. La segunda emite el informe en JSON por la salida estándar. El [evaluador](../scripts/evaluate_pilots.py) ejecuta las skills directamente sobre casos sintéticos, al margen de su activación en la aplicación. No modifica permisos, sesiones, índices ni pesos. Se conservan los tres comandos individuales con `--demo`.

AI Safety y Red Team comparten el E5 local en CPU. Se necesitan ONNX Runtime, tokenizers y los archivos verificados `model.onnx` y `tokenizer.json` en `outputs/phase25/model/` o en la carpeta indicada por `E5_MODEL_DIR`. Blue Team requiere NumPy para generar las ventanas de prueba. El flujo de evaluación funciona sin LLM, GPU ni descargas.

## Resultados y referencias

Los [resultados registrados](evaluaciones/pilotos-fase32.json) se calcularon a partir de las predicciones de cada ejecución. Se usaron las particiones reservadas existentes sin reentrenar ni mover umbrales. Las referencias constantes miden cuánto aporta el modelo frente a emitir siempre una misma respuesta. No representan el rendimiento de las reglas del MVP.

| Piloto | Aciertos | Aciertos de referencia | Referencia constante |
|---|---:|---:|---|
| [AI Safety](fase-27-ai-safety.md) | 23/32 | 10/32 | Ninguna etiqueta |
| [Blue Team](fase-29-anomalias-blue-team.md) | 336/400 | 200/400 | Ventana normal |
| [Red Team](fase-31-calidad-red-team.md) | 17/20 | 10/20 | Recomendación vaga |

- **AI Safety** exige que coincida todo el conjunto de etiquetas. El F1 macro es 71,89 %. La menor sensibilidad corresponde a exposición de información, con 2 de 6 casos detectados.
- **Blue Team** detectó 149 de 200 anomalías y marcó 13 de 200 ventanas normales. La sensibilidad fue 74,50 %, la tasa de falsos positivos 6,50 % y el F1 82,32 %. Solo reconoció 6 de 50 cambios moderados de volumen.
- **Red Team** emitió 18 decisiones y se abstuvo en 2 casos. Las abstenciones quedan fuera de los aciertos y dentro del denominador de 20. La cobertura fue 90 % y acertó 17 de las 18 decisiones emitidas.

Las 452 decisiones reproducidas incluyen errores y abstenciones. Sumar los aciertos de tareas distintas daría un peso desproporcionado a las 400 ventanas de Blue Team. Se mantienen las métricas por piloto. Son datos sintéticos ya utilizados en fases anteriores. Para recomendar activación faltan pruebas independientes sobre datos reales autorizados y una comparación contra las reglas operativas. Los tres pilotos siguen desactivados por defecto.

## Integridad y fallos parciales

El evaluador comprueba SHA-256 tras normalizar CRLF a LF en los corpus textuales y en la especificación de escenarios de Blue Team. Cada verificador contrasta las decisiones con sus referencias publicadas. Se comprueba además el tamaño de cada muestra.

El código de salida 0 indica que se reprodujeron las tres evaluaciones. El código 1 señala una evaluación incompleta. Los estados posibles son `reproduced`, `input_changed`, `incomplete`, `missing_resource` para archivos o importaciones ausentes y `check_failed` para errores de ejecución o discrepancias. El informe omite datos de entrada y mensajes de excepción. Para diagnosticar un fallo, utilizar el comando individual que aparece en pantalla.

Con `E5_MODEL_DIR` apuntando a un directorio inexistente, AI Safety y Red Team devolvieron `check_failed` por indisponibilidad del modelo. Blue Team completó las 400 ventanas y el proceso terminó con código 1.

## Pruebas y portabilidad

```sh
python -m pytest -q tests/deep_learning/test_evaluate_pilots.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase32.xml
python -m scripts.verify_delivery outputs/quality/phase32.xml
```

En Windows pasaron 566 pruebas y se omitieron 3 por ausencia de muestras opcionales ELF, AD1 y VMEM. La verificación de entrega compiló los perfiles lite y full con memoria local accesible y sin proveedor LLM válido. Ruff y pip check pasaron.

Windows con Python 3.12.10 y Kali Linux bajo WSL con Python 3.14.7 produjeron métricas idénticas en los tres pilotos. Las siete pruebas nuevas pasaron en WSL. Quedan pendientes la suite completa en Linux y la validación nativa en Canaima.
