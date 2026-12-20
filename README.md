# SovereignSec AI (v2.0)

Plataforma autónoma y soberana de ciberseguridad ofensiva, defensiva (SOC), seguridad en la nube, gobernanza de IA (AI Safety), privacidad (**AegisDoc**) y cumplimiento normativo (**GRC**).

## Perfiles de Hardware
- **`PROFILE=full`**: Optimizado para estaciones con GPU dedicada / aceleración ROCm y mayor RAM (ej. ASUS ROG Strix G18).
- **`PROFILE=lite`**: Ejecución secuencial estricta, menor consumo de memoria y modelos compactos para equipos ligeros.

## Inicio Rápido

La [guía de Ollama y DeepSeek](docs/ollama-deepseek.md) describe el selector global de la fase 35.1. En **GRC Líder → Análisis documental con los siete agentes** se puede elegir Ollama, DeepSeek o el modo híbrido. Solo las notas expresamente autorizadas y aceptadas por AegisDoc pueden salir a la nube.

En Linux con Bash y uv, sigue la [guía de Debian, WSL y Canaima](docs/fase-35-linux.md). Para una instalación nueva desde la raíz del proyecto, ejecuta

```bash
bash scripts/linux.sh setup --dl
bash scripts/linux.sh check
bash scripts/linux.sh ui
```

### Instalación con pip

1. Copia `.env.example` a `.env` y ajusta `PROFILE` y tus modelos locales en Ollama.
2. Instala dependencias: `pip install -r requirements.txt`
3. Ejecuta las pruebas base: `pytest`

Consulta el [cierre de la migración](docs/fase-10-cierre.md) para revisar las rutas compatibles, los resultados de las pruebas y las limitaciones.

## Consola y CLI

Consulta el [catálogo de skills de la fase 11](docs/fase-11-catalogo-skills.md) con `python -m src.skills`. El comando muestra las implementaciones registradas, las asignaciones y los permisos efectivos por agente y perfil sin ejecutar las skills.

La [fase 12](docs/fase-12-skills-grc-report.md) añade dos comprobaciones locales en ambos perfiles. GRC indica qué referencias carecen de evidencia registrada. Report avisa sobre identificadores y referencias vacíos o repetidos. Los avisos permiten continuar con el informe.

La [fase 13](docs/fase-13-privacidad-ia.md) añade las estadísticas de redacción de Aegis y la clasificación de riesgos de AI Safety. Streamlit muestra los recuentos por categoría y la severidad máxima del último análisis. Ambas skills se ejecutan localmente en lite y full.

La [fase 14](docs/fase-14-skills-documentales.md) completa la integración de los siete agentes. Las tres skills nuevas guardan en `state["artifacts"]` la cronología de registros de Blue Team, las correspondencias de controles de Cloud Sec y la revisión de campos documentales de Red Team. Los informes Markdown mantienen su formato.

La [auditoría documental de la fase 9](docs/fase-9-observabilidad.md) es local y está desactivada por defecto. Consulta su estado y las métricas guardadas con `python -m src.observability.metrics`.

El [clasificador documental opcional](docs/fase-7-deep-learning.md) está desactivado por defecto. Consulta su estado con `python -m src.main classify-document --profile full`. La [fase 8](docs/fase-8-entrenamiento-documental.md) permite reproducir el entrenamiento sintético en CPU. Los pesos experimentales quedan fuera del MVP.

La [fase 15](docs/fase-15-calibracion-documental.md) amplía el corpus sintético, compara las dos versiones sobre los mismos documentos y calibra las puntuaciones con una partición independiente. Ejecuta `python -m scripts.train_document_v2` con las dependencias opcionales instaladas para reproducir el experimento. El modelo queda en evaluación.

La [fase 16](docs/fase-16-integridad.md) combina cambios independientes de sesiones locales, avisa de conflictos de edición y conserva los hallazgos con identificadores repetidos. Cada rama paralela puede retirar sus propios artefactos. La persistencia usa `filelock`, incluido en las dependencias del proyecto.

La [fase 17](docs/fase-17-resultados-skills.md) permite añadir resultados al informe con `python -m src.main run --skills` o exportarlos con `python -m src.main run --skills json > skills.json`. Abre el JSON en **GRC Líder → Consultar resultados de skills de otra ejecución**. Aegis, AI Safety y GRC también permiten descargar sus resultados locales.

La [fase 18](docs/fase-18-observabilidad-avanzada.md) correlaciona el grafo, los agentes y las skills con una traza local por ejecución. La auditoría sigue desactivada por defecto. Incluye rotación, retención y recuento de descartes. Consulta las últimas trazas con `python -m src.observability.metrics --recent 5` y selecciona una mediante `--trace ID`.

La [fase 19](docs/fase-19-automatizacion-calidad.md) añade instalaciones reproducibles con `uv.lock` y verificaciones de GitHub Actions para Windows. Se comprueban la instalación base y el extra `dl`, las dependencias, Ruff, la suite completa, la CLI y Streamlit. La instalación habitual con pip sigue disponible.

La [fase 20](docs/fase-20-evaluacion-rag.md) compara la recuperación original con la reordenación léxica opcional `RAG_MODE=hybrid`. Se mantiene `legacy` por defecto para preservar la cobertura en consultas difíciles. Ambos modos comparten el índice actual. Ejecuta `python -m scripts.evaluate_rag` para comparar ambos perfiles en colecciones temporales.

La [fase 21](docs/fase-21-fuentes-documentales.md) registra las fuentes del BOE y Gretel AI en un manifiesto. Recupera los originales locales con `python -m scripts.verify_sources --download` y verifica las huellas sin red con `python -m scripts.verify_sources`.

La [fase 22](docs/fase-22-dataset-documental-v3.md) prepara 2.298 ejemplos de clasificación y 618 extractos normativos por separado. Ejecuta `python -m scripts.build_document_v3` tras verificar las fuentes. El proceso no entrena modelos ni modifica el índice activo.

La [fase 23](docs/fase-23-clasificador-documental-v3.md) entrena y calibra v3 con `python -m scripts.train_document_v3`. El piloto sigue desactivado tras comparar las tres versiones en 63 casos nuevos y 128 históricos.

La [fase 24](docs/fase-24-documentos-reales.md) compara v3 con dos variantes entrenadas con documentos reales. El piloto equilibrado acierta 5 de 12 casos externos frente a 3 de v3 y sigue desactivado.

La [fase 25](docs/fase-25-corpus-multilingue.md) reúne 200 documentos reales y compara E5 y MiniLM multilingües con los vectores léxicos. E5 acierta 24/32 en español y 51/56 en inglés. La evaluación permanece fuera del MVP.

La [fase 26](docs/fase-26-rag-e5.md) añade `RAG_MODE=e5` y `RAG_MODE=e5_hybrid` con una colección GRC independiente. Ejecuta `python -m scripts.evaluate_rag_e5 --download --keep-index` para preparar el piloto. Se conserva `legacy` por defecto.

La [fase 26.1](docs/fase-26-1-semantica-grc-report.md) incorpora cuatro skills opcionales de revisión semántica para GRC y Report. Se habilitan por separado en `config/skills.yaml`. Ejecuta `python -m scripts.check_semantic_skills` para verificar E5 local sin cambiar permisos.

La [fase 27](docs/fase-27-ai-safety.md) incorpora la clasificación multietiqueta opcional de AI Safety con E5 local. Ejecuta `python -m scripts.check_ai_safety --demo` para ver las 32 predicciones de prueba sin cambiar permisos.

La [fase 29](docs/fase-29-anomalias-blue-team.md) incorpora un autoencoder local opcional para Blue Team, desactivado por defecto. Ejecuta `python -m scripts.check_blue_anomaly --demo` para ver dos ventanas de eventos sintéticos sin modificar la configuración.

La [fase 31](docs/fase-31-calidad-red-team.md) añade la revisión opcional de la claridad de las medidas correctivas de Red Team con E5 local. Ejecuta `python -m scripts.check_red_quality --demo` para comparar las 20 decisiones con las etiquetas esperadas.

La [fase 32](docs/fase-32-evaluacion-pilotos.md) evalúa AI Safety, Blue Team y Red Team en una sola ejecución local. Usa `python -m scripts.evaluate_pilots` para ver las métricas por tarea o añade `--json` para obtener el informe estructurado.

La [fase 33](docs/fase-33-observabilidad-dl.md) añade métricas locales de inferencia, respaldo y latencia por modelo. Ejecuta `python -m scripts.check_dl_observability` para probar los tres pilotos en un registro temporal o `python -m src.observability.metrics --dl` para consultar la auditoría local.

La [fase 34](docs/fase-34-optimizacion-dl.md) evita cargas simultáneas del mismo E5 y cálculos repetidos dentro de cada lote. Ejecuta `python -m scripts.benchmark_dl` para medir los tres pilotos con entradas sintéticas.

La [fase 35](docs/fase-35-linux.md) incorpora un lanzador para Linux, validado en Debian 13.5 bajo WSL, y amplía la configuración de CI a Windows y Ubuntu. La validación nativa de Canaima queda para la fase 36.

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

Usa `create_runtime` con el perfil del estado e inicializa el catálogo. Si la configuración del proveedor es inválida, el runtime permite continuar sin inferencia. Cada agente devuelve un nuevo `SecurityState` con los hallazgos, controles y artefactos correspondientes.

```python
from src.agents.cloud_sec_agent import run_cloud_sec
from src.agents.report_agent import run_report
from src.runtime.dependencies import create_runtime
from src.runtime.profile_manager import load_profile
from src.state.security_state import SecurityState


def report_iac(state: SecurityState, content: str, filename: str) -> str:
    profile = load_profile(state["profile"])
    runtime = create_runtime(profile)
    runtime.store.seed_baseline_controls()
    reviewed = run_cloud_sec(state, runtime, filename=filename, source=content)
    return run_report(reviewed, runtime)["artifacts"]["final_report_md"]
```

`run_red_team()` revisa cabeceras e inventarios HTTP ya capturados. El inventario acepta líneas como `GET /metrics 200`. `run_blue_team()` acepta eventos de texto o JSON por línea y genera artefactos Sigma/YARA cuando encuentra las señales correspondientes. Pasa los eventos con `logs=` para conservar la correlación por fuente en memoria. `run_ai_safety()` revisa el contexto saneado y `run_grc()` consolida los hallazgos y las referencias normativas. El modelo recibe observaciones resumidas y redactadas, con los límites de contexto y recuperación del perfil.

### Auditoría de exportaciones con Red Team

En Streamlit abre **Red Team**, indica el alcance autorizado (por ejemplo, `192.0.2.0/28`) y el activo del informe (por ejemplo, `192.0.2.10`). Pega un hallazgo por línea o incorpora archivos de un mismo formato. Pulsa **Analizar hallazgos** y descarga el informe o los artefactos de la sesión. La IP delimita el informe y no se usa para abrir conexiones. Cambiar una entrada oculta los resultados anteriores.

El formato `findings` acepta texto UTF-8 de hasta 500 caracteres por línea. Usa descripciones depuradas y omite credenciales, cookies y datos personales. Las reglas de clasificación por palabras clave asignan un tema por línea y una prioridad fija de revisión. Divide las observaciones que abarquen varios controles. El texto importado sigue pendiente de verificación incluso si declara un hallazgo confirmado. El informe propone una acción y la evidencia necesaria para cerrar cada observación. Las entradas sin coincidencia requieren revisión manual.

Desde la raíz del proyecto, con el entorno virtual activo, prueba los datos ficticios incluidos.

```powershell
python -m src.main red-team --scope tests/fixtures/red_team/scope.json --input nmap 192.0.2.10 tests/fixtures/red_team/services.xml --input har app.example.test tests/fixtures/red_team/web.har
python -m src.main red-team --scope tests/fixtures/red_team/scope.json --input findings 192.0.2.10 tests/fixtures/red_team/notes.txt
python -m src.main check_kali_tools
python -m pytest -q tests/test_red_team_audit.py
```

Cada `--input` indica formato, activo y archivo local UTF-8. Se admiten hasta 12 archivos de 4 MiB y 2.000 registros cada uno. Para revisar la integridad con WSL añade `--distro kali-linux` al primer comando. Los bytes pasan por stdin a SHA-256 y, para HAR e inventarios AD, a la comprobación de tipo de jq. El análisis de contenido se hace en Python. Las rutas montadas como `/mnt/c/...` se traducen en Windows.

- El alcance obligatorio admite IP, CIDR, host exacto o URL exacta. Un host incluye sus rutas y puertos, sin subdominios implícitos. Una URL restringe esquema, puerto y ruta. Un activo rechazado impide publicar el lote. El perfil `recon` importa evidencia existente. `audit` también identifica valores CORS comprobados en la captura. Se rechaza `exploit`.
- El lector `nmap` admite XML, texto con cabecera de host y formato grepeable. Se requiere un único activo por archivo. Los lectores `nxc` y `smbclient` conservan inventario básico y ciertos códigos de rechazo, sin identificar usuarios. Para los recursos SMB se esperan columnas separadas por |. Los formatos `bloodhound`, `rusthound` y `sharphound` aceptan el mismo esquema JSON por dominio con `meta.type` y `data[].Properties.domain`, sin ZIP. `curl` acepta cabeceras de respuesta, `har` y `caido-har` aceptan entradas HAR, `gobuster` requiere una URL base y `katana` acepta URLs o JSONL. `sqlmap`, `xsstrike` y `metasploit` solo reconocen algunos avisos textuales pendientes de verificación. No se ejecutan herramientas de evaluación contra destinos.
- `check_kali_tools` comprueba SHA-256 local y en WSL, además de jq. Solo el diagnóstico con `--install-jq --scope RUTA` y una política `audit` con `auto_install` en `true` puede solicitar jq si falta, vía APT y sudo no interactivo. El diagnóstico JSON registra las comprobaciones e instalación. Requiere permisos preexistentes. El análisis normal nunca instala paquetes.
- Cada sesión en `outputs/red_team/` contiene `report.md`, `report.json`, `facts.json`, `purple.json` y `manifest.json` con las huellas de los cuatro archivos. El manifiesto comprueba integridad frente a una copia de confianza. Conserva aparte los originales y protege los informes, que incluyen activos, rutas, versiones y argumentos de verificación.

En Python, `src.agents.red_team_agent.analyze_exports(policy, inputs)` devuelve fuentes y hechos. Usa `src.red_team.reporting.to_blue_case(facts)` para obtener un `CaseEvidence` compatible con `render_case_report((case,))`. Para incorporar hallazgos al flujo de Reporte llama a `run_red_team(state, runtime, policy=policy, inputs=inputs)`. El parámetro opcional `scorer` de `analyze_exports` recibe únicamente tipo, estado, número de fuentes distintas y prioridad inicial. Debe devolver un entero de 0 a 100.

### Laboratorio de revisión de evidencias

En **Red Team**, usa el alcance y activo `192.0.2.10`. Selecciona `nmap`, pega el contenido de `tests/fixtures/red_team/services.txt` y carga `services.xml` y `services.gnmap` del mismo directorio. Tras analizar, pregunta «¿Qué discrepancias hay?» o «¿Qué consta sobre el puerto 443?». La interfaz conserva los hechos en sesión mientras no cambien las entradas. La consulta usa filtros locales por palabras clave. La CLI vuelve a leer las entradas y omite la publicación cuando recibe `--question`.

```powershell
$lab = "tests/fixtures/red_team"
python -m src.main red-team --scope "$lab/scope.json" `
  --input nmap 192.0.2.10 "$lab/services.txt" `
  --input nmap 192.0.2.10 "$lab/services.gnmap" `
  --question "¿Qué discrepancias hay?"
```

Los ejemplos sintéticos discrepan sobre TCP/80. Los registros idénticos de TCP/443 se consolidan con sus referencias. Los hashes acreditan la identidad de los bytes revisados, sin probar que dos originales sean independientes. El motor recoge CVE expresas en notas, avisos compatibles y el atributo de salida de scripts XML de puerto. Una referencia puede incluir una negación o una corrección. La aplicabilidad requiere cotejar el inventario de parches. Los mapeos de [descubrimiento de servicios](https://attack.mitre.org/techniques/T1046/) y [cuentas de dominio](https://attack.mitre.org/techniques/T1087/002/) orientan la revisión de telemetría, sin reconstruir una intrusión a partir del inventario.
