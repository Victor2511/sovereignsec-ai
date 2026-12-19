# Fase 23 · Clasificador documental v3

**Decisión — mantener el piloto desactivado.** V3 supera los tres umbrales en la prueba nueva. Toda la mejora frente a v2 procede de Gretel. En los casos históricos hay cuatro aciertos menos y empeora la calibración. La muestra es sintética y no acredita el rendimiento en documentos reales.

## Comparación sobre los mismos documentos

| Método | Aciertos nuevos | F1 macro nuevo | F1 macro histórico |
|---|---:|---:|---:|
| Reglas | 40/63 | 0,5388 | 0,6645 |
| Centroides | 53/63 | 0,7604 | 0,6498 |
| V1 | 30/63 | 0,3986 | 0,7180 |
| V2 calibrado | 43/63 | 0,6008 | **0,7558** |
| V3 antes y después de calibrar | **61/63** | **0,9609** | 0,7288 |

| Origen | V1 | V2 | V3 |
|---|---:|---:|---:|
| Gretel | 23/53 | 35/53 | 53/53 |
| Manual | 7/10 | 8/10 | 8/10 |
| Histórico de v1 | 40/48 | 39/48 | 37/48 |
| Histórico de v2 | 52/80 | 58/80 | 56/80 |
| Total histórico | 92/128 | 97/128 | 93/128 |

Frente a v2, v3 corrige 18 errores sin perder aciertos nuevos. La diferencia de exactitud es +28,57 puntos porcentuales (intervalo del 95 % de +18,18 a +39,34). En el histórico corrige 8 y pierde 12, con una diferencia de −3,13 puntos (−10,16 a +3,91). Este último intervalo incluye cero. Se usaron 10.000 remuestreos pareados por grupo, con semilla 42 y 58 grupos nuevos y 128 históricos.

| Clase nueva | Aciertos | Precisión | Sensibilidad | F1 |
|---|---:|---:|---:|---:|
| Política | 4/4 | 1,000 | 1,000 | 1,000 |
| Contrato | 33/33 | 0,971 | 1,000 | 0,985 |
| Procedimiento | 8/10 | 1,000 | 0,800 | 0,889 |
| Informe | 16/16 | 0,941 | 1,000 | 0,970 |

Los diez casos manuales son procedimientos. V3 confundió `manual-test-5` con informe (44,47 %) y `manual-test-8` con contrato (46,46 %). La fuente y la clase están asociadas y solo hay cuatro políticas. Antes de activar el modelo conviene validar con documentos reales autorizados, varias fuentes por clase y una muestra independiente de procedimientos y políticas.

## Entrenamiento y calibración

El [entrenador](../scripts/train_document_v3.py) coteja el manifiesto de [fase 22](fase-22-dataset-documental-v3.md), valida las particiones y rechaza vectores vacíos o repetidos. Reconstruye v1 y v2 con sus subconjuntos originales. Ambos SHA-256 coinciden con los publicados. Los 618 extractos del BOE quedan fuera del clasificador.

Se ajustó el MLP de 1024 → 64 → 32 → 4 con 1.781 ejemplos, Adam, tasa 0,003 y semilla 42. Sobre 226 ejemplos de validación se seleccionó la época 41 por pérdida mínima (F1 macro 0,7775). El entrenamiento terminó en la época 51, con paciencia 10 y máximo 80. Se reservó un conjunto de 100 ejemplos para ajustar la temperatura de 0,887247, incorporada a la última capa. Las etiquetas de los 191 casos de evaluación se conservaron.

| Conjunto | Pérdida logarítmica antes → después | Brier antes → después | Error de calibración ECE antes → después |
|---|---:|---:|---:|
| Calibración | 0,46254 → 0,45932 | 0,23637 → 0,23417 | 0,06277 → 0,05948 |
| Prueba nueva | 0,16498 → 0,15200 | 0,07304 → 0,06768 | 0,08292 → 0,08700 |
| Histórico | 0,77443 → 0,79529 | 0,39796 → 0,40116 | 0,06075 → 0,10283 |

En las tres métricas se prefieren valores bajos. El ajuste mejora la pérdida y Brier en la prueba nueva, pero aumenta el ECE en ambas evaluaciones. En el [informe completo](evaluaciones/documental-v3.json), `passed=true` indica F1 macro ≥ 0,85, sensibilidad mínima ≥ 0,75 y ventaja ≥ 0,02 sobre la mejor referencia simple (+0,2005). La decisión de uso figura por separado en `activation_recommended=false`.

## Reproducción y compatibilidad

Desde la raíz con el entorno de entrenamiento del proyecto (NumPy 2.5.5), las dos primeras órdenes solo son necesarias para reconstruir los datos.

```powershell
python -m scripts.verify_sources --download
python -m scripts.build_document_v3
python -m scripts.train_document_v3
python -m pytest -q -ra --tb=short
```

El directorio local `outputs/documental_v3/` contiene historial, predicciones sin texto, referencias, pesos sin calibrar, métricas y configuración aislada. El modelo `models/exported/document-synthetic-v3.npz` dentro de ese directorio tiene SHA-256 `d8e5dae28a50847fe8eacdbc58897288b4624c67d5f2604f7b7d630d20f284f7`. Dos ejecuciones produjeron pesos y métricas idénticos. La configuración experimental se usa solo para comprobar la inferencia con DocumentClassifier. No se modifica la configuración activa, el índice RAG ni los pesos del MVP.

**Verificación** — 475 pruebas aprobadas, 3 omitidas por ausencia de las muestras opcionales ELF, AD1 y VMEM, 0 fallos. Pasaron Ruff, pip check y la validación del informe JUnit. La CLI `classify-document` conservó `disabled` en full y `profile_disabled` en lite.
