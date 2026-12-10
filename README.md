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

`load_profile()` toma `PROFILE` del entorno del proceso o de `.env` y usa `full` cuando la variable está ausente. Los parámetros de ambos perfiles se definen en `config/profiles.yaml`.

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

### Caso Blue Team · SOC y DFIR

Abre la pestaña **Caso Blue Team** para combinar PCAP/PCAPNG, exportaciones JSON de Volatility 3 y muestras. Incorpora cada exportación con su plugin (`info`, `pslist`, `pstree`, `cmdline`, `netscan`, `dlllist`, `malfind`, `svcscan` o `modules`). El hilo conserva las observaciones saneadas para preguntas de seguimiento. **Cerrar y limpiar caso** descarta el caso activo de la sesión.

El modo **Campo** devuelve valores y referencias literales con su certeza. El modo **Informe forense** organiza cronología, fuentes, correlaciones, marcos defensivos, detecciones y remediación. El modo **Automático** elige el informe al pedirlo explícitamente. Las consultas del caso se resuelven localmente sobre observaciones estructuradas.

```powershell
python -m src.main dfir --pcap red.pcapng --question "¿Cuál fue la ruta UNC?"
python -m src.main dfir --volatility info=info.json --question "¿Cuál es la base del kernel?"
python -m src.main dfir --memory-dump memdump.mem --question "¿Cuál es la base del kernel?"
python -m src.main dfir --memory-dump /mnt/c/casos/memdump.mem --memory-plugin filescan --question "¿Qué archivos ves en memoria?"
python -m src.main dfir --sample muestra.bin --yara reglas.yar --question "¿Qué familia sugiere la muestra?"
python -m src.main dfir --pcap red.pcapng --volatility netscan=netscan.json --sample muestra.bin --mode report
```

El caso acepta hasta 12 archivos. En Streamlit, usa **Ruta local de un volcado .mem grande** para abrir el original desde disco sin pasar por el límite de subida de 25 MiB. Inicia el servidor en `127.0.0.1` como en el ejemplo de este README, o configura `DFIR_LOCAL_ROOT` con la carpeta que el servidor puede leer. Desde Windows puedes usar una ruta de unidad o su equivalente `/mnt/c/...`. Las rutas nativas de Kali se resuelven mediante WSL cuando está disponible.

Streamlit ejecuta `windows.info` al incorporar un volcado. Las preguntas y **Preparar informe forense** seleccionan los demás plugins offline. Puedes subir exportaciones JSON o TSV juntas y la interfaz identifica el plugin por las columnas o el nombre del archivo. En la CLI, `--memory-plugin` permite elegir plugins explícitamente. La caché `data/dfir_cache/` conserva observaciones filtradas por huella y plugin. Si faltan símbolos, configura `DFIR_SYMBOLS_DIR` en Streamlit o usa `--memory-symbols` en la CLI.

Para capturas, el caso usa TShark cuando está disponible y complementa el resultado con el parser local. El límite de reconstrucción TCP es configurable de 0,5 a 4 MiB por mensaje mediante la interfaz o `--stream-mib`. Las respuestas sobre contenido citan bytes, huellas, confirmaciones y estados observados. La interfaz muestra el inventario de herramientas locales y de Kali en **Entorno de análisis**.

#### Aprovisionamiento de herramientas en Kali WSL

Para habilitar instalación automática, establece `DFIR_WSL_AUTO_INSTALL=1` en `.env` o en el entorno del servidor. El caso primero busca las herramientas del entorno virtual y Windows, luego las instaladas en `kali-linux`. Si necesita una herramienta faltante, solicita un paquete fijo del repositorio configurado en Kali. APT usa `sudo -n`, por lo que necesita autorización no interactiva ya configurada para esos comandos. El modo está pensado para un servidor de análisis administrado. [Interoperabilidad de Windows y WSL](https://learn.microsoft.com/en-us/windows/wsl/interop)

Las consultas al inventario solo detectan instalaciones. La ingesta puede solicitar `tshark`, `tcpdump`, `binutils`, `volatility3`, `python3-yara` o `upx-ucl` según la capacidad que falta. El código vuelve a detectar el ejecutable después de APT. Si Kali, los permisos o el paquete faltan, conserva el análisis disponible y acepta exportaciones forenses. Los resultados y las limitaciones se muestran en Campo e Informe. [Repositorio de Kali](https://pkg.kali.org/)

Para un volcado de 1 GiB o más, la CLI permite cinco minutos por plugin de forma predeterminada. Ajusta este plazo con `--memory-timeout` de 30 a 900 segundos o desde **Opciones de memoria** en Streamlit. La ruta local permite analizar un volcado grande directamente desde disco.

```powershell
python -m src.main dfir --pcap C:/casos/capture.pcapng --mode report
python -m src.main dfir --memory-dump /mnt/c/casos/memdump.mem --memory-plugin info --memory-timeout 300 --question "¿Cuál es la base del kernel?"
python -m src.main dfir --sample C:/casos/muestra.exe --unpacked-sample C:/casos/copia.exe --question "¿Qué APIs y cadenas se observaron?"
```

Para muestras, usa `pefile`, cadenas ASCII/UTF-16, hashes y reglas YARA locales. Cuando existe, se usa también `strings` para cadenas ASCII con offsets. El informe separa dominios compatibles con tráfico del sistema de los pivotes de investigación y exporta el inventario y el Markdown localmente.

El análisis estático acepta ZIP y EML. Para un ZIP cifrado, usa el campo **Contraseña del ZIP** en Streamlit o `--sample archivo.zip --zip-password` en la CLI. El caso cita cabeceras declaradas, adjuntos, cargas recuperadas de regiones PE reconocibles y sus hashes. Las cadenas de creación de tareas, controladores y mensajes se presentan como indicios estáticos.

La ingesta coteja automáticamente las huellas con el catálogo local versionado en `src/tools/sample_intelligence_catalog.json`. El catálogo contiene referencias públicas por hash y se usa también al incorporar un EML sin archivos complementarios. **Descargar huellas de muestras** exporta los indicadores observados, incluidos los de componentes recuperados. La cobertura de atribución depende de las fuentes disponibles en el catálogo y de los indicadores adicionales que se aporten.

Para cotejar huellas con inteligencia conocida, adjunta un JSON en **Indicadores de inteligencia por hash** o usa `--sample-intel indicadores.json`. El JSON contiene una lista de objetos con `hash` (SHA-256 o SHA-1), `source` (URL HTTPS) y campos opcionales `family`, `actor`, `first_written` y `account`. Solo se muestran registros cuya huella coincide con bytes analizados y se conserva la fuente declarada. Para `account` se requiere además una coincidencia literal con offset en los bytes del componente.

Pregunta «¿Qué cadenas relevantes aparecen en la muestra?» para ver FQDN, IP, URL sin parámetros, rutas, claves de registro e indicios de herramientas. El triaje de empaquetado distingue las importaciones del stub de las observaciones de una copia descomprimida. La entropía alta se registra como indicio, sin asignarle automáticamente una familia o un empaquetador.

Para revisar importaciones, pregunta «¿Qué APIs aparecen en la tabla PE y cuáles son compatibles con el stub?». Para analizar una copia obtenida en el laboratorio, adjúntala a la muestra original en Streamlit o usa `--unpacked-sample copia.bin`. El caso registra la huella de cada archivo y la procedencia de sus observaciones.

La opción `--native-upx` de la CLI (o `DFIR_NATIVE_UPX=1` en el servidor de Streamlit) prueba UPX local o en Kali cuando coinciden firma y secciones UPX y falta una copia aportada. Opera sobre archivos temporales. Para muestras no confiables, usa una copia obtenida en un entorno aislado. [Consideraciones de seguridad de UPX](https://github.com/upx/upx/blob/devel/doc/upx-doc.html)

**Entorno de análisis** detecta Ghidra e IDA en `PATH` o mediante `DFIR_GHIDRA_HOME` (raíz de Ghidra) y `DFIR_IDA_PATH` (ruta al ejecutable). Genera la exportación en tu herramienta y adjúntala en Streamlit o con `--ghidra-export ghidra.json` o `--ida-export ida.json`. El adaptador importa JSON normalizado y comprueba el SHA-256 contra la muestra original o la copia adjunta. El límite por exportación es de 2 MiB y todas las listas son opcionales. Los offsets de archivo son enteros decimales y las direcciones se expresan como texto hexadecimal. Las cadenas se cotejan con los bytes del binario.

```json
{
  "sha256": "<SHA-256 del archivo analizado>",
  "imports": [{"module": "KERNEL32.dll", "name": "VirtualAlloc", "address": "0x401020"}],
  "functions": [{"name": "entry", "address": "0x401000"}],
  "strings": [{"value": "lab.example.test", "file_offset": 512}],
  "xrefs": [{"from": "0x401000", "to": "0x401020"}]
}
```

Para analizar una captura guardada, ejecuta `python -m src.main run --profile lite --evidence-file captura.pcapng` o selecciónala en **Registros SOC** en Streamlit. Se admiten PCAP, PCAPNG y logs de texto, JSON, JSONL o CSV de hasta 25 MiB. La ingesta analiza hasta 5000 paquetes por defecto, agrega bytes declarados por flujo y muestra el resumen redactado en **Privacidad**. La inspección DNS y HTTP cubre mensajes completos disponibles en un paquete. En HTTP se conservan el método, el host, una ruta generalizada y la familia del User-Agent.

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
