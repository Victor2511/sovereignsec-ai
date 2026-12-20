# Fase 29 · Detección de anomalías en Blue Team

**Estado del piloto**. La skill `blue_team.log_anomaly_score` queda desactivada en ambos perfiles. Su señal sirve para priorizar una revisión humana. Las reglas, hallazgos, severidades y salidas Sigma y YARA conservan su comportamiento.

## Demostración local

Desde la raíz del proyecto con el entorno de desarrollo activo, ejecuta

```sh
python -m scripts.check_blue_anomaly --demo
```

El script compara las posiciones marcadas con la [evaluación publicada](evaluaciones/blue-ae-v1.json) y procesa 40 eventos ficticios como los de [blue_demo.json](../data/datasets/blue_demo.json). Con un umbral de 1,281, la primera ventana obtiene 0,209 y la segunda 2,562. El pico de volumen de la segunda merece revisión. El error de reconstrucción no es una probabilidad de incidente.

Para probar el flujo completo, cambia únicamente `enabled` a `true` en la entrada de esta skill en [config/skills.yaml](../config/skills.yaml), reinicia la aplicación y ejecuta

```sh
python -m src.main run --profile lite --kind logs --evidence-file data/datasets/blue_demo.json --skills
```

La CLI y Streamlit comparten la presentación de resultados de skills del flujo de agentes. El analizador independiente de archivos DFIR queda fuera de esta integración. Restaura `enabled: false` al terminar. Si faltan los pesos o falla la verificación SHA-256, el agente informa de la indisponibilidad y mantiene las reglas.

## Datos y método

El [adaptador](../src/tools/blue_windows.py) revisa hasta 1.000 registros emitidos por el normalizador. Acepta registros con alguna señal reconocida de fallo de autenticación, volumen saliente, puerto o dirección de destino. Forma ventanas consecutivas de 20 eventos válidos en orden de entrada, sin solapamiento ni separación por equipo. Indica registros ignorados, sobrantes y truncamiento. Si quedan menos de 20 eventos válidos, esa parte queda sin puntuar.

El modelo recibe seis medidas por ventana. Son la fracción de fallos, la fracción con volumen informado, la media y el máximo de log(1 + bytes salientes) entre volúmenes presentes y los recuentos de puertos y destinos distintos divididos por 20. Los identificadores y mensajes no se pasan al autoencoder.

El [entrenamiento](../scripts/train_blue_anomaly.py) usa NumPy, 600 ventanas normales sintéticas, estandarización y una red 6 → 8 → 2 → 8 → 6 con tanh y salida lineal. Se optimiza el error cuadrático medio con Adam durante 250 épocas. El percentil 98 de otras 200 ventanas normales fija el umbral en 1,28095676. Las semillas de entrenamiento, calibración y prueba son independientes. No se utilizaron historiales ni evidencias de casos.

```sh
python -m scripts.train_blue_anomaly
```

El comando escribe un candidato y métricas en `outputs/phase29/` sin reemplazar los [pesos incluidos](../models/blue_ae_v1.json). Dos entrenamientos locales produjeron la misma huella SHA-256 registrada en la evaluación. La inferencia numérica usa la biblioteca estándar en CPU y normaliza los finales de línea antes de verificar la huella.

## Evaluación sintética

| Escenario | Señaladas | Total |
|---|---:|---:|
| Normal | 13 | 200 |
| Fallos de autenticación | 50 | 50 |
| Pico de volumen | 44 | 50 |
| Diversidad de destinos | 49 | 50 |
| Cambio moderado de volumen | 6 | 50 |

Se obtuvieron 149 verdaderos positivos, 187 verdaderos negativos, 13 falsos positivos y 51 falsos negativos. La precisión fue del 91,98 %, la sensibilidad del 74,50 %, el F1 del 82,32 % y la tasa de falsos positivos del 6,50 %. El percentil de calibración no garantiza una tasa fija en prueba.

La prueba usa datos del mismo generador con semillas nuevas. Reproducir 400 decisiones comprueba consistencia entre entornos, incluida la reproducción de errores. Antes de activar el modelo conviene validar con registros reales autorizados separados por origen y periodo, medir falsas alarmas por equipo y revisar los cambios moderados de volumen, donde se omitieron 44 de 50 casos.

## Verificación y portabilidad

- Windows con Python 3.12.10. Pasaron 13 pruebas específicas y la suite completa registró 547 aprobadas y 3 omitidas por falta de muestras opcionales ELF, AD1 y VMEM. Se ejecutó la verificación de entrega en ambos perfiles sin proveedor LLM válido. Ruff y pip check pasaron.
- Kali Linux bajo WSL con Python 3.14.7. Pasaron las 9 pruebas unitarias del detector y se reprodujeron las 400 decisiones. Quedan pendientes la suite completa en Linux y la validación nativa en Canaima.

```sh
python -m pytest -q tests/deep_learning/test_blue_anomaly.py tests/integration/test_blue_anomaly_agent.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase29.xml
python -m scripts.verify_delivery outputs/quality/phase29.xml
```
