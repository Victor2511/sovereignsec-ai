# Fase 15. Entrenamiento y calibración documental

Base `5049c01`, rama `feat/skills-and-dl-mvp`. **El piloto queda desactivado.** En la prueba nueva, v2 acertó 58 de 80 documentos y v1 acertó 52. La mejora observada es incierta, las políticas siguen siendo difíciles y la calibración produjo resultados mixtos. El [informe JSON](evaluaciones/documental-v2.json) conserva métricas por clase, matrices de confusión, estadísticas de confianza agrupadas en diez tramos, errores, parámetros y huellas.

## Datos y límites

Solo se encontró el [corpus sintético previo](../data/datasets/documental_v1/). Se redactaron [fuentes adicionales en español](../data/datasets/documental_v2/) sin usar documentos privados, sesiones ni evidencias. La ampliación añade 880 ejemplos. Se conservan los archivos originales y se reutilizan únicamente sus particiones de entrenamiento y validación para los ajustes correspondientes.

| Partición | Composición | Por clase | Total |
|---|---|---:|---:|
| Entrenamiento | 768 anteriores y 80 plantillas nuevas por 8 temas | 352 | 1.408 |
| Validación | 80 anteriores y 24 plantillas nuevas por 4 temas | 44 | 176 |
| Calibración | Textos individuales nuevos | 16 | 64 |
| Prueba final | Textos individuales nuevos | 20 | 80 |
| Regresión histórica | Prueba de la fase 8 sin reutilizar para ajustes | 12 | 48 |

En total hay 1.776 ejemplos, de los cuales 1.728 pertenecen al experimento nuevo y 48 sirven para regresión. Las cuatro clases son política, contrato, procedimiento e informe. Las nuevas fuentes incluyen textos cortos, disposiciones generales, obligaciones entre partes, instrucciones y resultados de revisiones. Algunos textos emplean vocabulario de otra clase, como un procedimiento para archivar contratos.

El [cargador](../src/intelligence/deep_learning/training/dataset.py) comprueba temas, plantillas y documentos normalizados entre particiones. Se verificaron 1.776 vectores distintos y no vacíos después del saneamiento. Los identificadores y etiquetas quedan fuera de las características de entrada. Las variantes de cada plantilla permanecen juntas. Los textos proceden del mismo proceso sintético y pueden compartir estilo o frases. La prueba reservada permite comparar estas versiones, pero no demuestra rendimiento en organizaciones reales.

## Método y reproducción

El [experimento](../scripts/train_document_v2.py) vuelve a entrenar v1 con sus datos originales y v2 con los ampliados. Ambas usan la representación léxica local de 1.024 dimensiones, las capas ReLU de 64 y 32 unidades y cuatro salidas. Se conservaron Adam, semilla 42, tasa 0,003, máximo de 80 épocas y paciencia de 10. V2 completó 48 épocas y seleccionó la 38 por menor pérdida de validación. En validación logró exactitud de 72,73 % y F1 macro de 0,7352.

Con los pesos congelados, el [calibrador](../src/intelligence/deep_learning/evaluation/calibration.py) minimiza la pérdida logarítmica de los 64 ejemplos de calibración. Busca por bisección una temperatura inversa entre 0,1 y 4. Se obtuvo **T = 0,704874**. Al dividir los pesos y el sesgo de la última capa por T se conserva el formato de inferencia del MVP. Una temperatura inferior a uno concentra más probabilidad en la clase preferida.

La prueba nueva y la histórica se evaluaron después del ajuste. No se modificaron los parámetros a partir de sus resultados. El clasificador del MVP recargó el NPZ y reprodujo las etiquetas originales y las puntuaciones calibradas dentro de tolerancia numérica en los 128 casos. La temperatura conserva el orden de las clases.

## Comparación sobre los mismos 80 documentos

| Método | Aciertos | Exactitud | F1 macro |
|---|---:|---:|---:|
| Reglas | 51 | 63,75 % | 0,6430 |
| Centroides de v2 | 50 | 62,50 % | 0,6108 |
| Red v1 | 52 | 65,00 % | 0,6507 |
| Red v2 antes y después de calibrar | 58 | 72,50 % | 0,7249 |

V2 corrigió 14 fallos de v1 y perdió 8 aciertos. El incremento observado fue de 7,5 puntos porcentuales de exactitud. El intervalo descriptivo del 95 % por remuestreo pareado de documentos va de −3,75 a +18,75 puntos, con 10.000 repeticiones y semilla 42. Incluye cero y no captura el sesgo de procedencia sintética.

En los 48 documentos de regresión, v1 reprodujo la matriz de fase 8 con 40 aciertos y F1 macro de 0,8320. V2 obtuvo 39 aciertos y 0,8095. Las dos pruebas tienen composiciones distintas y se informan por separado.

### Matriz de v2 en la prueba nueva

Las filas indican la clase real. Las cuatro columnas de recuentos indican la predicción.

| Real | Política | Contrato | Procedimiento | Informe | Sensibilidad | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Política | 11 | 4 | 1 | 4 | 0,55 | 0,595 |
| Contrato | 2 | 16 | 0 | 2 | 0,80 | 0,727 |
| Procedimiento | 1 | 1 | 17 | 1 | 0,85 | 0,895 |
| Informe | 3 | 3 | 0 | 14 | 0,70 | 0,683 |

La red supera en 0,0819 de F1 macro a la mejor referencia simple, por encima del mínimo de 0,02. Incumple dos de los tres criterios de fase 8. El F1 macro quedó por debajo de 0,85 y la sensibilidad mínima fue 0,55 frente al objetivo de 0,75. Políticas e informes reúnen 15 de los 22 errores.

## Fiabilidad de las puntuaciones

Valores menores son mejores. NLL es la pérdida logarítmica media, Brier suma las diferencias cuadráticas de las cuatro probabilidades frente a la etiqueta real y ECE mide la diferencia absoluta ponderada entre confianza máxima y frecuencia de acierto en diez tramos de igual anchura.

| Muestra | Variante v2 | NLL | Brier | ECE |
|---|---|---:|---:|---:|
| Calibración | Original | 0,5304 | 0,2808 | 0,0898 |
| Calibración | Calibrada | 0,5020 | 0,2723 | 0,0771 |
| Prueba nueva | Original | 0,7248 | 0,3797 | 0,0948 |
| Prueba nueva | Calibrada | 0,7347 | 0,3776 | 0,1013 |

En la prueba nueva mejoró ligeramente Brier, pero empeoraron NLL y ECE. Por ejemplo, la puntuación de una predicción incorrecta del caso `v2-test-procedimiento-10-01` subió de aproximadamente 0,90 a 0,97. Las puntuaciones no justifican decisiones automáticas. El tamaño de muestra hace que los resultados por tramo sean especialmente variables.

## Artefactos y compatibilidad

Desde la raíz, con el entorno del MVP y las dependencias opcionales de `requirements-dl.txt` instaladas, ejecutar

```powershell
python -m scripts.train_document_v2
python -m pytest tests/deep_learning -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase15.xml
python -m src.main classify-document --profile full
python -m src.main classify-document --profile lite
```

El directorio local `outputs/documental_v2/` contiene las cinco particiones JSONL, historial, predicciones, métricas, pesos sin calibrar en `checkpoint-raw.npz` y pesos calibrados en `models/exported/document-synthetic-v2.npz`. El registro `config/models.yaml` del experimento se activa exclusivamente para verificar la exportación. Mantenerlo separado del registro de la aplicación. El archivo calibrado ocupa 272.686 bytes y su SHA-256 es `724c933a0d28e58d6c616c7c19389165f16494449c9fe34076e142e844cdbd3c`.

Dos ejecuciones con NumPy 2.5.5, una en una copia aislada, produjeron los mismos once archivos byte por byte. El proyecto conserva la configuración anterior. La CLI devolvió `disabled` en full y `profile_disabled` en lite.

| Ejecución | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| Fase 14 | 378 | 0 | 3 |
| Deep Learning, 3,39 s | 34 | 0 | 0 |
| Fase 15 completa, 55,69 s | 390 | 0 | 3 |

La suite completa se ejecutó sobre una exportación aislada con las modificaciones de código, datos, scripts y pruebas verificadas por hash. Los 381 casos anteriores conservaron su estado según JUnit. Las [12 pruebas nuevas](../tests/deep_learning/test_document_v2.py) cubren particiones, entradas inválidas, calibración, métricas, exportación y aislamiento. Los 34 casos de Deep Learning están incluidos en el total. Las omisiones requieren las muestras externas de `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

## Antes de valorar la activación

Preparar un corpus autorizado y anonimizado, con revisión de etiquetas por especialistas, especialmente para políticas e informes. Separar por organización, familia documental y versión. Mantener una partición de calibración representativa y otra prueba inédita. Repetir la comparación pareada y revisar los errores de alta confianza. Conservar las dos pruebas sintéticas de esta entrega como regresiones sin usarlas para seleccionar ajustes posteriores.
