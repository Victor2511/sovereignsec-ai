# Fase 8 · Entrenamiento y evaluación documental

**Decisión de entrega.** El modelo `synthetic-v1` queda en evaluación. Acertó 40 de 48 casos y obtuvo un F1 macro de 0,8320, por debajo del mínimo de 0,85 fijado para este piloto. La configuración del MVP sigue desactivada. El [informe JSON](evaluaciones/documental-v1.json) conserva métricas, huellas y los ocho errores.

## Datos y alcance

Al faltar un corpus etiquetado, se generaron 896 textos breves sintéticos en español para probar el proceso completo. No se usaron sesiones, evidencias ni documentos de usuarios. Las [fuentes del conjunto](../data/datasets/documental_v1/) están en JSON. Cada partición tiene la misma cantidad de políticas, contratos, procedimientos e informes.

| Partición | Diseño | Por clase | Total |
|---|---|---:|---:|
| Entrenamiento | 64 plantillas × 12 temas | 192 | 768 |
| Validación | 20 plantillas × 4 temas nuevos | 20 | 80 |
| Prueba | Textos redactados individualmente | 12 | 48 |

Las plantillas y temas de entrenamiento se separaron de los de validación. Se verificaron duplicados normalizando mayúsculas y espacios. Solo el texto alimenta la red. Las variaciones de una plantilla comparten estructura y los ejemplos de prueba tienen el mismo origen sintético. Con 12 casos por clase, un error cambia la sensibilidad de esa clase en 8,33 puntos porcentuales.

## Entrenamiento y selección

El [entrenador](../src/intelligence/deep_learning/training/trainer.py) ajusta desde cero la arquitectura de la fase 7. Tras el saneamiento con AegisDoc, el vector local normalizado de 1024 componentes entra en dos capas ReLU de 64 y 32 unidades y una salida softmax de cuatro clases. Se usó NumPy en CPU, Adam con lote completo, semilla 42, tasa 0,003, máximo de 80 épocas y paciencia de 10.

Se completaron 80 épocas. La menor entropía cruzada de validación fue 0,59736 en la época 73, cuyos pesos se conservaron. En validación se obtuvo 72,5 % de exactitud y 0,7215 de F1 macro. Se evaluó el modelo seleccionado sin ajustar parámetros a partir de la prueba. Las 48 etiquetas obtenidas al recargar el archivo con `DocumentClassifier` coincidieron con las de la red en memoria.

## Resultados de prueba

| Método | Exactitud | F1 macro |
|---|---:|---:|
| Reglas por palabras clave | 70,83 % | 0,7006 |
| Centroide por clase con similitud coseno | 72,92 % | 0,7207 |
| Red neuronal | 83,33 % | 0,8320 |

La red superó en 0,1114 a la mejor referencia, frente al mínimo exigido de 0,02. La sensibilidad mínima alcanzó el umbral de 0,75. El tercer criterio, F1 macro ≥ 0,85, quedó a 0,0180. Se exigían los tres criterios.

La tabla combina la matriz de confusión de la red con las métricas por clase. Las filas indican la etiqueta real y las cuatro columnas centrales de recuentos indican la predicción.

| Real | Política | Contrato | Procedimiento | Informe | Precisión | Sensibilidad | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Política | 9 | 1 | 1 | 1 | 0,750 | 0,750 | 0,750 |
| Contrato | 1 | 11 | 0 | 0 | 0,846 | 0,917 | 0,880 |
| Procedimiento | 0 | 1 | 11 | 0 | 0,846 | 0,917 | 0,880 |
| Informe | 2 | 0 | 1 | 9 | 0,900 | 0,750 | 0,818 |

Seis errores corresponden a políticas e informes. El informe `test-informe-09-01` se clasificó como política con una puntuación de 0,938. La puntuación softmax carece de calibración y conviene mantener revisión humana. La latencia local sobre 48 llamadas, excluida la carga, tuvo mediana de 0,912 ms y percentil 95 de 1,121 ms.

## Reproducción y compatibilidad

Desde la raíz del proyecto, con el entorno del MVP activo y las dependencias opcionales de `requirements-dl.txt` instaladas, ejecutar

```powershell
python -m scripts.train_document
python -m src.main classify-document --profile full
python -m pytest tests/deep_learning -q --tb=short
python -m pytest -q -ra --tb=short
```

El [script](../scripts/train_document.py) regenera en `outputs/documental_v1/` las tres particiones JSONL en `dataset/`, el historial, las predicciones y las métricas en `history.json`, `predictions.json` y `metrics.json`. El registro experimental `config/models.yaml` dentro de esa carpeta activa los pesos únicamente para la evaluación aislada. Evitar copiarlo sobre la configuración del proyecto. La CLI del proyecto devolvió `disabled` con versión nula.

El archivo `models/exported/document-synthetic-v1.npz` del experimento ocupa 272686 bytes. Su SHA-256 es `68da777b92e427bcfadd5d8c4376d003b5b23cda99e0b0365fd7fa734b84b523`. Dos ejecuciones con Python 3.12 y NumPy 2.5.5 produjeron archivos idénticos para pesos, historial, predicciones y las tres particiones. Las mediciones de tiempo pueden variar.

| Verificación | Aprobadas | Omitidas | Fallos |
|---|---:|---:|---:|
| Suite de fase 7 | 302 | 3 | 0 |
| Deep Learning de fase 8 | 22 | 0 | 0 |
| Suite completa de fase 8 en 53,36 s | 309 | 3 | 0 |

La suite completa se ejecutó en una copia aislada de `3a23b8e` con los cambios de código, datos y pruebas verificados por hash. Los 305 casos previos conservaron su estado según los informes JUnit. Las tres omisiones requieren muestras externas mediante `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. Las [siete pruebas nuevas](../tests/deep_learning/test_document_training.py) cubren datos, métricas, gradientes, parada temprana y exportación aislada.

## Antes de activar el modelo

Reunir documentos reales autorizados y anonimizados, revisar etiquetas con especialistas y separar por origen y familia documental para evitar que versiones del mismo documento crucen particiones. Reservar una prueba nueva y más amplia, evaluar especialmente políticas e informes y comprobar la calibración antes de automatizar decisiones. Conservar esta prueba sintética como regresión. La fase 9 queda pendiente.
