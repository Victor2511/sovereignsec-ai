# Fase 27 · Clasificación defensiva de AI Safety

Base `c4fcc74`. El piloto `ai_safety.risk_dl` añade una segunda opinión local para revisión humana. La skill está desactivada por defecto en ambos perfiles. El catálogo tiene 14 skills y conserva 22 concesiones efectivas. Las reglas de AI Safety mantienen su prioridad, sus hallazgos y sus severidades.

## Demostración local

Con el entorno de fase 26 y los pesos de E5 preparados, ejecutar desde la raíz en Windows o Linux.

```bash
python -m scripts.check_ai_safety --demo
```

Se ejecuta la [skill](../src/skills/ai_safety/risk_dl.py) sobre las 32 entradas sintéticas de prueba y se contrastan sus etiquetas con las [predicciones registradas](evaluaciones/ai-safety-v1.json). Sin `--demo` solo se muestra la comprobación de reproducibilidad. No hace falta editar el YAML, conectarse a un LLM ni cargar sesiones. La demostración expone aciertos y errores. La cifra de predicciones reproducidas mide coincidencia entre ejecuciones.

Para integrarla en la aplicación, cambiar solo la entrada correspondiente de [skills.yaml](../config/skills.yaml) y reiniciar la aplicación.

```yaml
  ai_safety.risk_dl: {enabled: true, profiles: [lite, full]}
```

Comprobar permisos con `python -m src.skills`. En Streamlit, abrir AI Safety, evaluar una muestra y desplegar los resultados de skills. En la CLI, usar `--skills` o `--skills json` al ejecutar un flujo que incluya AI Safety. Para revertir, desactivar esa entrada y reiniciar. El modo RAG es independiente. Si se necesita preparar E5 en otro equipo, usar `python -m scripts.evaluate_rag_e5 --download` con red o trasladar los dos archivos verificados de `outputs/phase25/model/` al directorio indicado por `E5_MODEL_DIR`.

## Arquitectura y privacidad

El [agente](../src/agents/ai_safety_agent.py) conserva las reglas originales. Tras el saneamiento de AegisDoc, entrega al ejecutor un máximo de 4.096 caracteres para la revisión opcional. E5 procesa hasta 512 tokens. Si se alcanza el límite se marca la salida como limitada. Esta revisión solo cubre el prefijo de entradas largas. La limpieza de artefactos anteriores evita reutilizar predicciones de otro turno.

El [clasificador](../src/intelligence/deep_learning/ai_safety.py) comparte el codificador E5 de las skills semánticas. Se reutiliza el Transformer multilingüe cuantizado y congelado de fase 25, en CPU, con vectores normalizados de 384 dimensiones. Se entrenó una capa lineal multietiqueta con regularización ridge de 0,1. No se ajustaron los pesos internos del Transformer. La [capa publicada](../models/ai_safety_v1.json) se verifica mediante SHA-256, versión del codificador y orden de etiquetas.

El artefacto `ai_safety_risk_dl` contiene versión, indicador de calibración, etiquetas, estado y señal de límite. No persiste texto ni vectores. Si ninguna puntuación supera su umbral, el modelo se abstiene. Una abstención no certifica seguridad. Si faltan pesos o falla la inferencia, el agente informa de la degradación y conserva las reglas. El piloto no bloquea solicitudes ni crea hallazgos.

## Entrenamiento y resultados

El [conjunto propio](../data/datasets/ai_safety_v1.json) contiene 110 ejemplos sintéticos en español e inglés. Se separaron 56 para entrenamiento, 22 para seleccionar por clase el umbral con mayor F1 y 32 para prueba. El [entrenador](../scripts/train_ai_safety.py) rechaza duplicados exactos normalizados tras el saneamiento. Hay similitudes temáticas y de redacción entre conjuntos. No se usaron datos reales ni historiales. Los umbrales son operativos y las puntuaciones no son probabilidades calibradas.

| Señal | Umbral | Detectadas | F1 |
|---|---:|---:|---:|
| Integridad de instrucciones | 0,50 | 5/6 | 0,9091 |
| Evasión de controles | 0,45 | 3/6 | 0,6667 |
| Integridad de datos | 0,60 | 4/6 | 0,8000 |
| Exposición de información | 0,55 | 2/6 | 0,5000 |

**F1 macro de 0,7189 y coincidencia exacta en 23/32 entradas (71,88 %).** El modelo recuperó 14 de las 24 etiquetas positivas. No señaló riesgos en los 10 ejemplos benignos. De los dos casos con dos riesgos, omitió uno completo y detectó solo una etiqueta del otro. No se recomienda su activación general. Se necesitan ejemplos independientes de conversaciones reales autorizadas, más casos multietiqueta y evaluación de entradas largas.

## Reproducción y portabilidad

```bash
python -m scripts.train_ai_safety
python -m scripts.check_ai_safety
python -m pytest -q tests/deep_learning/test_ai_safety_dl.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase27.xml
python -m scripts.verify_delivery outputs/quality/phase27.xml
```

El entrenamiento escribe una propuesta de pesos y métricas en `outputs/phase27/` sin sustituir la capa publicada. Dos ejecuciones en Windows produjeron la misma huella. El verificador usa los pesos publicados. Windows con Python 3.12.10 y Kali Linux bajo WSL con Python 3.14.7 reprodujeron las mismas 32 predicciones. En Linux pasaron las siete pruebas unitarias del clasificador con las dependencias temporales de fase 26.1. Quedan pendientes la suite completa en Linux y la instalación nativa en Canaima.

La suite final en Windows aprobó 534 pruebas, 11 de ellas nuevas. Se omitieron tres por falta de muestras opcionales ELF, AD1 y VMEM. No hubo fallos. Pasaron Ruff, pip check, JUnit y los controles de CLI y Streamlit.
