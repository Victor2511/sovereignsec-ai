# Fase 19 · Automatización y calidad del software

La referencia es el commit `50c96be` de la fase 18, con 433 pruebas aprobadas y tres omisiones. El MVP conserva los comandos, los perfiles, el formato de las sesiones y la configuración de auditoría y clasificación documental.

## Integración continua

[Calidad del MVP](../.github/workflows/quality.yml) se activa en push, pull request o ejecución manual. Los dos trabajos independientes usan Windows Server 2022, CPython 3.12.10 y uv 0.14.0, con acceso de lectura al repositorio y acciones fijadas por commit. El límite de cada trabajo es de 25 minutos. La matriz instala primero la base o la variante con el extra `dl`. Cada trabajo verifica el bloqueo, comprueba las dependencias, ejecuta Ruff, corre pytest con Streamlit AppTest y comprueba la CLI.

[verify_delivery.py](../scripts/verify_delivery.py) lee el informe JUnit generado por la suite. Exige la presencia y aprobación de las comprobaciones de CLI, Streamlit, inferencia en CPU y ausencia del componente opcional. Solo admite la omisión de los tres casos que necesitan recursos forenses locales. Las nuevas omisiones y las ejecuciones incompletas que pierdan esas pruebas obligatorias bloquean la entrega. Los informes locales quedan en `outputs/quality/`, fuera de Git.

El script comprueba `check` y `classify-document` en ambos perfiles con memoria temporal y un proveedor de prueba sin configurar. La suite comprueba el arranque y la interacción de Streamlit mediante AppTest. Se conserva la ejecución local sin credenciales de proveedores.

## Reproducir en Windows

Desde la raíz del repositorio, con CPython 3.12.10 y uv 0.14.0 disponibles, ejecutar en PowerShell. La variable de entorno dirige la instalación a un entorno de calidad independiente. Para la segunda variante cambia `base` por `dl` y repite el bloque.

```powershell
$variante = "base"
$env:UV_PROJECT_ENVIRONMENT = "$PWD/outputs/quality/venv-$variante"
$env:UV_PYTHON = "3.12.10"
$env:PYTHONUTF8 = "1"
$env:LLM_PROVIDER = "invalid-provider-for-test"
uv lock --check
if ($variante -eq "dl") {
    uv sync --locked --no-build --extra dl
} else {
    uv sync --locked --no-build
}
uv pip check --python "$env:UV_PROJECT_ENVIRONMENT/Scripts/python.exe"
uv run --no-sync ruff check src scripts tests
uv run --no-sync python -m pytest -q -ra --tb=short --junitxml="outputs/quality/$variante.xml"
uv run --no-sync python -m scripts.verify_delivery "outputs/quality/$variante.xml"
```

Las variables anteriores son de la sesión de PowerShell. Usa una terminal separada para evitar que afecten al proveedor habitual. La instalación mediante `pip install -r requirements.txt` sigue disponible. Para reproducir las versiones y hashes usa [uv.lock](../uv.lock). [pyproject.toml](../pyproject.toml) declara dependencias directas, el extra documental y el grupo de desarrollo. Se explicitaron las importaciones directas de LangSmith y Lark. No se modificó el mínimo declarado de Python 3.11. La matriz se concentra en la versión 3.12.10 probada localmente.

Para cambiar dependencias, actualizar los manifiestos de pip y el proyecto, ejecutar `uv lock`, revisar el cambio en el bloqueo y repetir ambas instalaciones. Las pruebas comparan las listas heredadas con las declaraciones del proyecto. Ruff revisa errores de sintaxis y las reglas de Pyflakes en la aplicación, los scripts y las pruebas.

## Mantenimiento y compatibilidad

- [OCR compartido](../src/services/ocr.py) reúne la búsqueda de Tesseract y la lectura opcional de imágenes para Aegis y AI Safety. Conserva el comportamiento sin OCR y las rutas de las vistas.
- [Historial de Blue Team](../src/services/blue_team/history.py) concentra la conversión de respuestas y la lectura de registros anteriores. Se mantiene la interfaz de la vista DFIR.
- La ruta `src.runtime.llm_client` sigue dando servicio a consumidores internos. La fachada `src.agents.blue_team_case` sigue en uso por la CLI y Streamlit. Se verificó su compatibilidad sin retirar las rutas.
- Se corrigió la importación ausente de JSON en la vista de adjuntos, con pruebas para documentos válidos y mal formados. También se hizo explícita una reexportación de excepciones y se retiró una asignación local sin uso.

## Resultados locales

| Entorno en Windows | Aprobadas | Omitidas | Fallos | Duración de pytest |
|---|---:|---:|---:|---:|
| Base limpia | 445 | 3 | 0 | 38,48 s |
| Limpia con extra DL | 445 | 3 | 0 | 39,46 s |
| Entorno original del MVP | 445 | 3 | 0 | 39,00 s |

Hay 448 pruebas distintas, 12 más que en la fase 18. Las tres omisiones corresponden a `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. Las duraciones corresponden a esta ejecución local y pueden variar.

Las dos instalaciones limpias contienen 133 paquetes compatibles cada una. NumPy 2.5.5 también se instala indirectamente con ChromaDB, ONNX Runtime, pandas, pydeck y Streamlit. La ausencia del componente opcional se simula en pruebas. Instalar el extra no activa el modelo. En ambas variantes la CLI devolvió `profile_disabled` en lite y `disabled` en full. Pasaron Ruff, la validación del bloqueo, las comprobaciones de dependencias y las verificaciones del informe.

Se validaron el YAML y los comandos localmente. Queda pendiente la primera ejecución en los servidores de GitHub después de publicar el flujo. No se validaron proveedores externos, OCR con el ejecutable real ni otros sistemas operativos. La fase 20 queda pendiente.
