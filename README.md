# SovereignSec AI (v2.0)

Plataforma autónoma y soberana de ciberseguridad ofensiva, defensiva (SOC), seguridad en la nube, gobernanza de IA (AI Safety), privacidad (**AegisDoc**) y cumplimiento normativo (**GRC**).

## Perfiles de Hardware
- **`PROFILE=full`**: Optimizado para estaciones con GPU dedicada / aceleración ROCm y mayor RAM (ej. ASUS ROG Strix G18).
- **`PROFILE=lite`**: Ejecución secuencial estricta, menor consumo de memoria y modelos compactos para equipos ligeros.

## Inicio Rápido
1. Copia `.env.example` a `.env` y ajusta `PROFILE` y tus modelos locales en Ollama.
2. Instala dependencias: `pip install -r requirements.txt`
3. Ejecuta las pruebas base: `pytest`

## Consola y CLI

Ejecuta estos comandos desde la raíz del proyecto.

```powershell
python -m src.main check --profile lite
python -m src.main run --profile lite --scenario CaudalSec
python -m streamlit run src/ui/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

En Streamlit puedes editar los escenarios sintéticos de SovereignSec AI, CaudalSec y ViaLens, seleccionar el perfil, filtrar hallazgos y descargar el informe Markdown. Para analizar un archivo desde la CLI, usa `python -m src.main run --scope "Auditoría local" --kind iac --evidence-file compose.yaml`. Los tipos de evidencia son `notes`, `http`, `logs` e `iac`.

`run_workflow()` compila el grafo, sanea la evidencia y carga el catálogo normativo. `lite` ejecuta los agentes en secuencia. `full` los agrupa con el límite de concurrencia del perfil y consolida los resultados en el orden declarado. Si falla la inferencia, el informe conserva los hallazgos deterministas y registra la incidencia.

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

## Agentes de análisis

Construye un `AgentRuntime` con el perfil del estado, un `ChromaStore` inicializado con el catálogo y un `LLMClient` del mismo perfil. Cada agente devuelve un nuevo `SecurityState` con los hallazgos, controles y artefactos correspondientes.

```python
from src.agents._common import AgentRuntime
from src.agents.cloud_sec_agent import run_cloud_sec
from src.agents.report_agent import run_report
from src.memory.chroma_store import ChromaStore
from src.runtime.llm_client import LLMClient
from src.runtime.profile_manager import load_profile
from src.state.security_state import SecurityState


def report_iac(state: SecurityState, content: str, filename: str) -> str:
    profile = load_profile(state["profile"])
    store = ChromaStore(profile=profile)
    store.seed_baseline_controls()
    runtime = AgentRuntime(profile=profile, store=store, llm=LLMClient(profile))
    reviewed = run_cloud_sec(state, runtime, filename=filename, source=content)
    return run_report(reviewed, runtime)["artifacts"]["final_report_md"]
```

`run_red_team()` revisa cabeceras e inventarios HTTP ya capturados. El inventario acepta líneas como `GET /metrics 200`. `run_blue_team()` acepta eventos de texto o JSON por línea y genera artefactos Sigma/YARA cuando encuentra las señales correspondientes. Pasa los eventos con `logs=` para conservar la correlación por fuente en memoria. `run_ai_safety_grc()` revisa el contexto saneado y recupera referencias normativas. El modelo recibe observaciones resumidas y redactadas, con los límites de contexto y recuperación del perfil.
