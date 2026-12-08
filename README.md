# SovereignSec AI (v2.0)

Plataforma autónoma y soberana de ciberseguridad ofensiva, defensiva (SOC), seguridad en la nube, gobernanza de IA (AI Safety), privacidad (**AegisDoc**) y cumplimiento normativo (**GRC**).

## Perfiles de Hardware
- **`PROFILE=full`**: Optimizado para estaciones con GPU dedicada / aceleración ROCm y mayor RAM (ej. ASUS ROG Strix G18).
- **`PROFILE=lite`**: Ejecución secuencial estricta, menor consumo de memoria y modelos compactos para equipos ligeros.

## Inicio Rápido
1. Copia `.env.example` a `.env` y ajusta `PROFILE` y tus modelos locales en Ollama.
2. Instala dependencias: `pip install -r requirements.txt`
3. Ejecuta las pruebas base: `pytest`

## Núcleo de privacidad e inferencia

`load_profile()` toma `PROFILE` del entorno del proceso o de `.env` y usa `lite` cuando la variable está ausente. Los parámetros de ambos perfiles se definen en `config/profiles.yaml`.

```python
from src.privacy.aegisdoc import AegisDoc

result = AegisDoc().sanitize("Contacto: persona@example.test")
privacy_fields = result.as_state_update()
```

`LLMClient().generate(prompt)` aplica AegisDoc y utiliza Ollama en la interfaz local. Para usar la API externa hay que seleccionar su proveedor, habilitar `ALLOW_EXTERNAL_API`, configurar el endpoint HTTPS, el modelo y la clave, y pasar `sensitivity="public"` únicamente para material de origen público. La detección mediante patrones complementa la clasificación del origen. Para registrar los envíos externos autorizados, configura el registro de Python en nivel `INFO` para `src.runtime.llm_client`.

## Memoria local y ejecución de herramientas

```python
from src.memory.chroma_store import ChromaStore

store = ChromaStore()
store.seed_baseline_controls()
controls = store.query_controls("copias de seguridad y restauración")
```

ChromaDB usa `CHROMA_PERSIST_DIR` (por defecto, `data/chroma_db` dentro del proyecto). La carga del catálogo se puede repetir sin duplicar registros. `query_controls()` devuelve hasta 6 controles en `full` y 3 en `lite`. La búsqueda usa vectores léxicos calculados localmente. Usa `index_document()` o `index_finding()` para aplicar AegisDoc antes de persistir.

`SandboxRunner().run("python", ["--version"])` comprueba la versión del intérprete. `SandboxRunner().run("json-validate", ["data/samples/ejemplo.json"])` valida un archivo JSON existente dentro del workspace sin imprimir su contenido. Configura el registro de Python en nivel `INFO` para `src.tools.sandbox_runner` si necesitas conservar la auditoría de ejecuciones exitosas.
