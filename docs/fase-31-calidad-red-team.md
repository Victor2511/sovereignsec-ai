# Fase 31 · Calidad documental de informes de Red Team

Base `238b176`. La [skill](../src/skills/red_team/report_quality.py) revisa la claridad de la acción correctiva en cada fila del informe del agente. Complementa la validación de referencias, responsables y evidencias. El catálogo queda en 16 skills y conserva las 22 concesiones efectivas por defecto.

## Demostración

Desde la raíz, con el entorno del MVP y los pesos locales de E5 de la fase 26, ejecutar

```sh
python -m scripts.check_red_quality --demo
```

La demo ejecuta directamente la skill sobre 20 recomendaciones sintéticas y muestra la etiqueta esperada junto a la decisión. Funciona sin cambiar permisos, sesiones ni proveedor LLM. En otro equipo, copiar los archivos verificados `model.onnx` y `tokenizer.json` a `outputs/phase25/model/` o indicar la carpeta con `E5_MODEL_DIR`. El codificador usa CPU, ONNX Runtime, NumPy y tokenizers. La aplicación no descarga pesos automáticamente.

Para probar la integración, cambiar solo la entrada de [skills.yaml](../config/skills.yaml) y reiniciar la aplicación.

```yaml
  red_team.report_quality_dl: {enabled: true, profiles: [lite, full]}
```

Al ejecutar un flujo que incluya al agente Red Team, consultar los resultados de skills en Streamlit o en la CLI con `--skills` o `--skills json`. Los índices empiezan en 1 y corresponden al orden de filas del agente. Para revertir, restaurar `enabled: false` y reiniciar.

## Alcance y privacidad

La [proyección documental](../src/agents/_domain_documents.py) comprueba permisos antes de preparar los datos. Sanea con AegisDoc solo el campo `remediation` de las primeras 32 filas. Omite el resto con un contador. La skill distingue texto ausente, vago, concreto, incierto, fuera de límite y modelo no disponible. Se abstiene al superar 1.024 caracteres o alcanzar 512 tokens. El artefacto `red_team_report_quality_dl` contiene versión, etiquetas por posición y recuento de filas omitidas. No incluye los textos ni los vectores.

La revisión sirve para pedir una redacción más precisa. No comprueba la corrección técnica de la medida, su ejecución ni su correspondencia con la evidencia. No cambia hallazgos, severidades o permisos. Se aplica a filas estructuradas del agente. Los archivos PDF o DOCX arbitrarios y la publicación independiente de exportaciones quedan fuera del piloto. Si falla E5 o la capa local, se indica indisponibilidad y se conserva el análisis habitual.

## Entrenamiento y resultados

El [corpus sintético](../data/datasets/red_quality.json) contiene 52 frases originales en español e inglés, sin historiales ni informes de clientes. Se reservaron 20 antes del entrenamiento. Las 32 restantes se distribuyen por igual entre acciones vagas y concretas. El [script](../scripts/train_red_quality.py) usa el Transformer multilingüe E5 congelado con vectores normalizados de 384 dimensiones y entrena una capa lineal ridge centrada con regularización 0,1. El margen de abstención fijo de ±0,15 no representa una probabilidad calibrada.

```sh
python -m scripts.train_red_quality
```

El candidato y las métricas quedan en `outputs/phase31/`. Dos ejecuciones en Windows produjeron la misma huella. El [clasificador](../src/intelligence/deep_learning/red_quality.py) verifica SHA-256, versión y revisión de E5 antes de usar la [capa publicada](../models/red_quality_v1.json).

| Etiqueta esperada | Vaga | Concreta | Abstención |
|---|---:|---:|---:|
| Vaga | 9 | 1 | 0 |
| Concreta | 0 | 8 | 2 |

En la [prueba reservada](evaluaciones/red-quality-v1.json) hubo 17 aciertos sobre 20, con cobertura de 18/20 (90 %) y 17/18 aciertos entre decisiones emitidas (94,4 %). El modelo consideró concreta la frase «Update the policy appropriately by Friday.» pese a faltar el cambio solicitado. Se abstuvo ante dos acciones concretas breves en español. Reproducir las decisiones incluye reproducir estos errores.

**Decisión de despliegue**. Mantener el piloto desactivado. La muestra es pequeña y sintética. Antes de activarlo, evaluar informes reales autorizados, separar por organización y plantilla y medir por idioma las recomendaciones vagas que pasan inadvertidas.

## Verificación

- Windows, Python 3.12.10. Pasaron 559 pruebas, incluidas 12 nuevas. Se omitieron 3 por falta de muestras opcionales ELF, AD1 y VMEM. La verificación de entrega compiló ambos perfiles con memoria local accesible y sin proveedor LLM válido. Ruff 0.17.8, pip check y git diff --check pasaron.
- La carga local de E5 se comparte con AI Safety. Se reprodujeron sus 32 predicciones previas en Windows.
- Kali Linux bajo WSL, Python 3.14.7. Pasaron 8 pruebas unitarias y se reprodujeron las mismas 20 decisiones del modelo que en Windows. Quedan pendientes la suite completa en Linux y la prueba nativa en Canaima.

```sh
python -m pytest -q tests/deep_learning/test_red_quality.py tests/integration/test_red_quality_agent.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase31.xml
python -m scripts.verify_delivery outputs/quality/phase31.xml
python -m scripts.check_ai_safety
```
