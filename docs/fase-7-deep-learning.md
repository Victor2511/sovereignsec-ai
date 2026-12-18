# Fase 7 · Inferencia neuronal documental opcional

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `1fa01833f1176ce725809b23ae8483fdc34f3d6a`

## Estado de entrega

La capa está implementada y desactivada por defecto. No se incluye un modelo entrenado ni se atribuye precisión a la red. Las pruebas usan matrices sintéticas temporales para verificar la ejecución. La fase 8 queda pendiente de entrenamiento, evaluación y decisión de publicación con datos autorizados.

La clasificación se solicita expresamente desde Python o la CLI. No se activa en el flujo de LangGraph, Streamlit ni las skills actuales. No utiliza conversaciones, muestras, evidencias, ChromaDB ni proveedores LLM como fuente automática de datos.

## Uso desde la raíz del proyecto

Con el entorno virtual activo, consultar el estado sin abrir ningún documento:

```powershell
python -m src.main classify-document --profile lite
python -m src.main classify-document --profile full
```

Con los valores de esta entrega, ambos comandos de consulta terminan con código 0 y muestran `profile_disabled` y `disabled`, respectivamente. El perfil lite nunca lee la configuración de modelos ni intenta abrir pesos. En full, `enable_deep_classifiers` permite consultar la configuración, pero no basta para activar el modelo.

Cuando exista un modelo aprobado, el comando para clasificar un único texto será:

```powershell
python -m src.main classify-document --profile full --file acta.txt
```

Se acepta texto UTF-8 de hasta 64 KiB. El texto se sanea con AegisDoc antes de calcular su vector. La nueva capa no registra ni devuelve el documento. La CLI imprime JSON con el estado y la versión y, cuando la operación tiene éxito, la etiqueta y la puntuación. Con archivo, el código de salida es 0 solo si se obtiene una predicción. Si el clasificador no está listo, no abre el archivo.

La API de Python permite reutilizar la misma instancia para varias llamadas:

```python
from src.intelligence.deep_learning import DocumentClassifier
from src.runtime.profile_manager import load_profile

classifier = DocumentClassifier(load_profile("full"))
if classifier.status == "ready":
    result = classifier.classify("Texto documental de ejemplo")
    if result.status == "ok":
        print(result.label, result.score)
```

## Estructura y contrato del modelo

| Componente | Responsabilidad |
|---|---|
| [models.yaml](../config/models.yaml) | Indicador de activación, arquitectura, versión y huella SHA-256. |
| [model_registry.py](../src/intelligence/deep_learning/model_registry.py) | Comprobar perfil, validar la configuración, leer los bytes locales y verificar la huella antes de cargar la red. |
| [inference.py](../src/intelligence/deep_learning/inference.py) | Validar el texto, aplicar AegisDoc y el vectorizador de fase 6 y devolver un resultado estructurado. |
| [document_classifier.py](../src/intelligence/deep_learning/architectures/document_classifier.py) | Cargar los seis tensores y ejecutar la red en CPU con NumPy. |

El clasificador `document_mlp_v1` utiliza un vector léxico de 1.024 componentes, dos capas densas con ReLU de 64 y 32 unidades y una salida softmax de cuatro clases. El orden fijo de las salidas es `politica`, `contrato`, `procedimiento`, `informe`. La puntuación representa el máximo de softmax y no es una probabilidad calibrada de acierto.

| Capa | Matriz de pesos | Sesgo |
|---|---|---|
| Primera | `w1` (1024, 64) | `b1` (64,) |
| Segunda | `w2` (64, 32) | `b2` (32,) |
| Salida | `w3` (32, 4) | `b3` (4,) |

Los tensores deben ser NumPy float32, finitos y sin objetos serializados. El archivo NPZ debe contener exactamente los seis nombres y admitir carga con `allow_pickle=False`. Tanto el archivo como la suma de tamaños descomprimidos deben caber en 512 KiB.

## Activación y reversión

1. Usar un entorno con las dependencias del MVP y, si hace falta, instalar `python -m pip install -r requirements-dl.txt`. La dependencia opcional se importa en la implementación neuronal al cargar pesos verificados. Otras bibliotecas del MVP pueden usar NumPy por su cuenta.
2. Solo tras validar un modelo, colocar su archivo local en `models/exported/document-<version>.npz`. Git ignora los directorios de exportación y checkpoints.
3. En `config/models.yaml`, registrar la versión y el SHA-256 esperado del artefacto aprobado en 64 caracteres hexadecimales minúsculos. Conservar la arquitectura y activar `enabled`. La comparación de huellas verifica integridad respecto de esa configuración, sin certificar la calidad ni la procedencia del modelo.
4. Consultar el estado en full y verificar `ready`. Para desactivar, cambiar `enabled` a `false` y crear una instancia nueva. Los procesos que conservan una instancia en memoria no recargan los cambios automáticamente.

## Estados de diagnóstico

| Estado | Interpretación |
|---|---|
| `profile_disabled`, `disabled` | El perfil no lo admite o la configuración lo desactiva. |
| `invalid_config` | Archivo de configuración ausente o incompatible, o activación sin versión o huella. |
| `missing_model`, `invalid_model` | Pesos ausentes, corruptos, incompatibles o con huella incorrecta. |
| `missing_dependency` | No se puede importar el backend de inferencia. |
| `ready`, `ok` | Red lista o clasificación realizada, respectivamente. |
| `invalid_input`, `inference_error` | El texto no se pudo procesar o se produjo un fallo numérico. |

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| [Fase 6](fase-6-intelligence.md) | 290 | 287 | 0 | 3 | 61,13 s |
| Pruebas propias de fase 7 | 15 | 15 | 0 | 0 | 2,02 s |
| Suite completa de fase 7 | 305 | 302 | 0 | 3 | 52,99 s |

Se verificaron los 290 identificadores y resultados previos por comparación de informes JUnit. Las tres pruebas omitidas siguen requiriendo muestras externas de ELF, imagen de equipo y memoria. El entorno de prueba ya incluía NumPy 2.5.5. No se instalaron paquetes ni se modificaron las dependencias base.

Las [pruebas de inferencia](../tests/deep_learning/test_document_inference.py) cubren la desactivación con NumPy bloqueado en un subproceso, estados de configuración y dependencias, huellas, archivos y tensores inválidos, saneamiento, límites de entrada, inferencia real con pesos sintéticos y CLI. También se confirmó que importar la CLI del MVP no importa la nueva capa. El ensayo con NumPy bloqueado se limita al clasificador desactivado, no al resto de dependencias de la aplicación.

La suite completa se ejecutó en una exportación aislada del commit base con los cambios superpuestos y verificados por hash. Para repetirla con el entorno virtual activo y la configuración de entrega:

```powershell
python -m pytest tests/deep_learning -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase7.xml
```
