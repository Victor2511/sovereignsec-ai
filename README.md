# SovereignSec AI

Plataforma de análisis ofensivo, defensivo y gobernanza de seguridad con siete agentes. Convierte notas, registros y evidencias autorizadas en hallazgos trazables, los contrasta con controles y genera informes Markdown. Se puede trabajar desde una consola web Streamlit o desde la terminal. El procesamiento local, la consulta a un LLM y los modelos experimentales se configuran por separado.

**Estado del MVP** · En desarrollo activo. El autor confirmó el funcionamiento en **Canaima Linux con DeepSeek**. La [validación de Linux](docs/fase-35-linux.md) recoge las pruebas en Debian bajo WSL. La automatización de Windows y Ubuntu está en [GitHub Actions](.github/workflows/). La prueba funcional de Canaima cubre esa combinación concreta de sistema y proveedor.

[Instalación](#instalaci%C3%B3n) · [Configuración](#configuraci%C3%B3n) · [Primera prueba](#primera-prueba) · [Arquitectura](#arquitectura) · [Agentes y skills](#agentes-y-skills) · [Privacidad y proveedores](#privacidad-y-proveedores) · [Datos y RAG](#datos-y-rag) · [Deep Learning](#deep-learning-experimental) · [Verificación](#verificaci%C3%B3n) · [Hoja de ruta](#hoja-de-ruta) · [Licencia](#propiedad-intelectual-y-licencia)

## Instalación

Abre una terminal en la raíz de la copia autorizada del repositorio, donde están `pyproject.toml` y `uv.lock`. Necesitas permisos de escritura y acceso a Internet para la instalación inicial sin caché. Usa un entorno diferente para cada sistema operativo. El perfil `lite` con DeepSeek permite probar la interfaz en una máquina virtual sin cargar un LLM en la GPU invitada.

### Qué se instala

| Archivo | Función |
| --- | --- |
| [pyproject.toml](pyproject.toml) | Declara las dependencias directas, la versión admitida de Python, el extra `dl` y las herramientas de desarrollo. |
| [uv.lock](uv.lock) | Fija las versiones resueltas y sus dependencias transitivas. `uv sync --locked` lee el archivo y falla si necesita actualizarlo. Se versiona en Git y nunca se ejecuta como programa. |
| [requirements.txt](requirements.txt) | Alternativa para instalar con pip. Sus rangos pueden resolver versiones diferentes al bloqueo de uv. |
| [requirements-dl.txt](requirements-dl.txt) | Complemento de pip para el clasificador opcional con NumPy. Se instala junto a la base. |
| [.env.example](.env.example) | Plantilla de configuración. Guarda los valores reales en `.env` fuera de Git. |

La ruta recomendada usa **uv y Python 3.12.10**. El bloqueo cubre paquetes Python. Los pesos de Ollama, el modelo E5, los conjuntos de evaluación y las herramientas externas tienen ciclos de instalación propios. Instalar el extra `dl` tampoco activa los pilotos.

### Windows con PowerShell

Si ya tienes `uv`, omite la primera línea. El comando `py` requiere Python instalado con su lanzador de Windows.

```powershell
py -m pip install uv==0.14.0
uv --version
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
uv sync --locked --no-build --python 3.12.10 --extra dl
uv pip check --python .\.venv\Scripts\python.exe
.\.venv\Scripts\python.exe -m src.main check --profile lite
```

Puedes omitir `--extra dl` para instalar la base. Si PowerShell no encuentra `uv`, abre una terminal nueva o prueba `py -m uv --version` y sustituye `uv` por `py -m uv` en los comandos.

### Canaima Linux, Debian y Ubuntu

Si ya funciona `uv --version`, pasa directamente a la preparación del proyecto. Para instalar uv de forma aislada en un sistema con Python 3 y el módulo `venv` disponible, ejecuta lo siguiente.

```bash
python3 -m venv "$HOME/.local/share/sovereignsec/uv-cli"
"$HOME/.local/share/sovereignsec/uv-cli/bin/python" -m pip install uv==0.14.0
export PATH="$HOME/.local/share/sovereignsec/uv-cli/bin:$PATH"
uv --version
```

Si falta `venv`, instala el paquete `python3-venv` de tu distribución. Si ya instalaste uv con pip para tu usuario y Zsh muestra `command not found`, prueba `export PATH="$(python3 -m site --user-base)/bin:$PATH"`. Conserva la línea `export` que corresponda en `~/.zshrc` o `~/.bashrc` para las siguientes terminales.

```bash
test -f .env || cp .env.example .env
chmod 600 .env
bash scripts/linux.sh setup --dl
bash scripts/linux.sh check
```

El [lanzador Linux](scripts/linux.sh) usa Bash incluso desde Zsh, prepara `.venv-linux` y comprueba ambos perfiles con `check`. Usa `setup` sin `--dl` para la base. Si compartes una carpeta con Windows, puedes definir `export SOVEREIGNSEC_LINUX_ENV="$HOME/.venvs/sovereignsec"` antes de **todos** los comandos del lanzador para guardar el entorno en el sistema de archivos Linux.

### Alternativa con pip

Elige una sola vía por entorno. Crea un entorno separado con Python 3.12 mediante `python -m venv .venv-pip` (en Linux usa `python3.12`). Actívalo con `.\.venv-pip\Scripts\Activate.ps1` en PowerShell o `source .venv-pip/bin/activate` en Bash. Después ejecuta lo siguiente.

```bash
python -m pip install -r requirements.txt -r requirements-dl.txt
python -m pip check
python -m src.main check --profile lite
```

Con pip utiliza los comandos directos de Python. El lanzador busca su propio entorno. Para reproducir las pruebas de integración continua usa uv con las dependencias de desarrollo.

## Configuración

Edita **`.env`** en la raíz. Las variables del proceso tienen prioridad. El selector global de Streamlit afecta a la sesión y `--mode` a una ejecución de CLI. Ninguno reescribe la plantilla.

| Modo | Valor de `INFERENCE_MODE` | Uso |
| --- | --- | --- |
| Ollama local | `local` | Inferencia en el servidor Ollama configurado. Para uso privado mantenlo en el equipo y deja `ALLOW_EXTERNAL_API=false`. |
| DeepSeek | `cloud` | API externa para contenido autorizado. Requiere red, clave y saldo. |
| Híbrido | `hybrid` | Ollama para el trabajo privado y DeepSeek para consultas públicas autorizadas. Prepara ambos proveedores. |

### Ejemplo para Canaima o Windows con DeepSeek

```dotenv
PROFILE=lite
INFERENCE_MODE=cloud
LLM_PROVIDER=ollama
ALLOW_EXTERNAL_API=true
EXTERNAL_API_PROVIDER=deepseek
EXTERNAL_API_BASE_URL=https://api.deepseek.com
DEEPSEEK_MODEL=deepseek-flash
DEEPSEEK_API_KEY=
RAG_MODE=legacy
CHROMA_PERSIST_DIR=./data/chroma_db
```

Completa `DEEPSEEK_API_KEY` solo en tu archivo local. `deepseek-flash` es el valor de la plantilla. Comprueba que el identificador esté disponible para tu cuenta. `LLM_PROVIDER` conserva la preferencia heredada si falta `INFERENCE_MODE`. La plantilla también contiene `EXTERNAL_API_KEY` y `EXTERNAL_API_MODEL` para la configuración genérica. Evita mantener dos claves distintas para la misma cuenta.

### Ejemplo para Ollama

```dotenv
PROFILE=lite
INFERENCE_MODE=local
LLM_PROVIDER=ollama
ALLOW_EXTERNAL_API=false
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL_LITE=qwen2.5-coder:1.5b
```

Con Ollama instalado y su servicio iniciado, comprueba `ollama list`. Si falta el modelo del ejemplo, descárgalo con `ollama pull qwen2.5-coder:1.5b`. Ajusta `OLLAMA_MODEL_FULL` y `OLLAMA_MODEL_LITE` a los nombres instalados. Dentro de una máquina virtual, `localhost` apunta al invitado. Reinicia Streamlit después de editar el entorno.

| [Perfil](config/profiles.yaml) | Agentes simultáneos | Presupuesto de contexto | Controles recuperados | Clasificadores profundos |
| --- | ---: | ---: | ---: | --- |
| `lite` | 1 | 4096 | hasta 3 | Deshabilitados por perfil |
| `full` | hasta 3 | 16 384 | hasta 6 | Sujetos a configuración y pesos |

El perfil predeterminado es `full`. El contexto efectivo también depende del cliente y del modelo. El perfil y el proveedor se eligen de forma independiente.

## Primera prueba

**1. Comprueba la configuración y abre Streamlit.** Si solo utilizas Ollama, omite la comprobación de DeepSeek. `--check` revisa la configuración local sin consumir saldo y deja pendiente la validación de la clave contra el servicio.

```powershell
# Windows
.\.venv\Scripts\python.exe -m src.main public-llm --provider deepseek --check
.\.venv\Scripts\python.exe -m streamlit run src/ui/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

```bash
# Linux
bash scripts/linux.sh cli public-llm --provider deepseek --check
bash scripts/linux.sh ui
```

**2. Abre [Streamlit](http://127.0.0.1:8501)** en el navegador del mismo sistema. En VirtualBox, abre el navegador dentro de Canaima. Elige `lite` y el proveedor. Prueba primero AegisDoc con `Contacto: persona@example.test` y verifica la redacción local.

**3. Valida una respuesta real.** En GRC Líder usa una nota ficticia como «La organización declara copias semanales. Falta evidencia de una prueba de restauración». Para DeepSeek revisa el contenido y confirma el envío. Comprueba el proveedor indicado, las referencias, los avisos y el informe descargado. Un informe generado solo con reglas tras un fallo del proveedor no acredita conectividad. Detén el servidor con `Ctrl+C`.

### Terminal

Los ejemplos con `python` presuponen el entorno activo. En Windows puedes sustituirlo por `.\.venv\Scripts\python.exe`. En Linux sustituye `python -m src.main` por `bash scripts/linux.sh cli`.

```bash
python -m src.main --help
python -m src.skills
python -m src.main run --profile lite --mode local --scenario CaudalSec --skills
python -m src.main run --help
```

Hay escenarios sintéticos de SovereignSec AI, CaudalSec y ViaLens. Para archivos propios indica el alcance con `--scope`, el tipo con `--kind` (`notes`, `http`, `logs` o `iac`) y la ruta con `--evidence-file`. Usa `--skills json` para inspeccionar resultados estructurados.

**Prueba opcional con coste.** Crea `politica.txt` con la nota ficticia anterior. La confirmación del flujo documental autoriza hasta siete solicitudes facturables. Utiliza únicamente notas públicas revisadas.

```bash
python -m src.main run --profile lite --mode cloud --kind notes --evidence-file politica.txt --confirm-public
```

## Arquitectura

La interfaz y la CLI comparten servicios. **LangGraph** coordina el flujo documental y las dependencias entre agentes. El cliente de inferencia se encarga del proveedor. Una pregunta en una pestaña puede resolverse con el contexto de ese caso sin lanzar el grafo completo.

```mermaid
flowchart TD
    UI[Streamlit] --> S[Servicios y configuración]
    CLI[CLI] --> S
    S --> W[Flujo documental]
    S --> C[Consulta de un caso]
    W --> P[Alcance, saneamiento y controles]
    P --> A[Aegis]
    A --> B[Blue Team]
    A --> R[Red Team]
    A --> I[AI Safety]
    A --> N[Cloud Sec]
    B --> M[Consolidación ordenada]
    R --> M
    I --> M
    N --> M
    M --> G[GRC Líder]
    G --> F[Report]
    F --> O[Informe Markdown y artefactos]
    C --> H[Respuesta contextual]
```

Las ramas representan dependencias lógicas. `lite` las recorre en secuencia y `full` las agrupa respetando su límite de concurrencia. `run_workflow()` consolida en orden estable. El estado compartido `SecurityState` recoge, entre otros datos, alcance, referencias, hallazgos, controles, resultados de skills en `artifacts` e incidencias en `errors`. Si la inferencia falla, el flujo puede conservar resultados deterministas. Revisa siempre los avisos antes de interpretar la cobertura del informe.

### Mapa del repositorio

```text
.
├── .github/workflows/     Automatización de calidad
├── .streamlit/            Configuración visual
├── config/                Perfiles, agentes, permisos, modelos y auditoría
├── data/                  Catálogos y datos locales de ejecución
├── docs/                  Diseño, decisiones, pruebas y comparativas
├── models/                Recursos de modelos del proyecto
├── outputs/               Artefactos generados según la ejecución
├── scripts/               Lanzador Linux, preparación, evaluación y diagnóstico
├── src/
│   ├── main.py            Entrada de la CLI
│   ├── ui/                Streamlit, paneles y chats
│   ├── services/          Casos de uso y persistencia de sesiones
│   ├── graph/ y state/    Orquestación y estado compartido
│   ├── core/              Contratos comunes y validación
│   ├── agents/            Responsabilidades por dominio
│   ├── skills/            Catálogo, permisos y ejecución
│   ├── privacy/           AegisDoc
│   ├── runtime/           Perfiles, clientes y adaptadores
│   ├── intelligence/      LLM, embeddings, RAG y aprendizaje profundo
│   ├── memory/            ChromaDB e índice auxiliar
│   ├── tools/ y red_team/ Procesamiento especializado de evidencias
│   └── observability/     Auditoría y métricas
└── tests/                 Pruebas y ejemplos controlados
```

## Agentes y skills

Streamlit presenta **cinco pestañas** para AegisDoc, Blue Team, Red Team, AI Safety y GRC Líder. **Cloud Sec y Report** participan en el flujo coordinado. La elección del proveedor afecta a las consultas que usan un LLM. Las validaciones de referencias, recuentos y reglas locales siguen teniendo su propia ejecución.

Una *skill* es una operación acotada con entradas y salidas validadas. La asignación de [agents.yaml](config/agents.yaml) y los permisos de [skills.yaml](config/skills.yaml) determinan qué puede ejecutar cada agente. El catálogo tiene **16 skills únicas**, nueve habilitadas y siete opcionales. Las dos compartidas se cuentan una sola vez.

| Agente | Responsabilidad y resultado | Skills de base | Opcionales |
| --- | --- | --- | --- |
| AegisDoc | Identifica y oculta datos sensibles, resume las categorías detectadas. | `aegis.redaction_summary` | — |
| Blue Team | Ordena registros y vincula observaciones con su fuente. | `blue_team.evidence_timeline` | `blue_team.log_anomaly_score` |
| Red Team | Copiloto de seguridad ofensiva y pentesting autorizado: analiza salidas técnicas (Nmap, XML, BloodHound, NXC, capturas y logs), propone hipótesis, rutas de ataque y mitigaciones, y valida la calidad de informes existentes. | `red_team.report_validation` | `red_team.report_quality_dl` |
| Cloud Sec | Relaciona evidencias de configuración con controles defensivos. | `cloud_sec.control_mapping` | — |
| AI Safety | Evalúa y clasifica riesgos de seguridad en IA y LLMs (inyección de prompts, *jailbreaks*, exposición de datos y controles alineados con OWASP LLM / ISO 42001), resumiendo severidad y hallazgos. | `ai_safety.risk_classification` | `ai_safety.risk_dl` |
| GRC Líder | Consolida hallazgos y marca controles sin evidencia registrada. | `grc.evidence_coverage`, `shared.word_count`, `shared.summarize` | `grc.evidence_mapping`, `grc.control_gap_semantic` |
| Report | Redacta el informe y avisa de referencias vacías o duplicadas. | `report.validate_references`, `shared.word_count`, `shared.summarize` | `report.semantic_consistency`, `report.citation_grounding` |

**Cómo leer un resultado.** En el ejemplo de las copias semanales, una política demuestra que existe una declaración. Para acreditar una restauración haría falta un registro de la prueba. GRC identifica la falta de respaldo, Report permite revisar las referencias y la persona responsable decide qué evidencia adicional solicitar. La similitud semántica por sí sola no demuestra cumplimiento.

### Trabajo con casos

* **Blue Team** reúne capturas PCAP/PCAPNG, exportaciones de Volatility 3 y observaciones de memoria. El modo Campo devuelve valores literales con fuentes. Informe forense organiza cronología, correlaciones y remediación. Automático adapta el formato a la pregunta. La disponibilidad de TShark, símbolos y herramientas de memoria afecta al detalle. Consulta `python -m src.main dfir --help`. El entorno opcional de Kali en WSL es específico de Windows y puede mantenerse desactivado con `DFIR_WSL_AUTO_INSTALL=0`.
* **Red Team** actúa como copiloto para pruebas ofensivas en **alcances autorizados** (`Alcance autorizado` y `Activo objetivo`). Permite adjuntar capturas, salidas `.nmap`, `.xml`, BloodHound `.json`, registros y notas para separar lo observado de las hipótesis a verificar, explorar rutas de ataque, comandos de reconocimiento/enumeración, manejo de shells y mitigación, además de contrastar y validar informes existentes conservando la procedencia de cada observación.
* **AI Safety** evalúa riesgos de seguridad en sistemas de IA y modelos de lenguaje (como inyección de prompts, *jailbreaks* o fugas de contexto), separando el resultado determinista por reglas de la valoración experimental del modelo. Comprueba las etiquetas, la severidad y la evidencia original antes de adoptar una decisión.
* **GRC Líder** permite trabajar con escenarios o notas, filtrar hallazgos, mapear brechas contra controles y descargar el informe. Revisa el alcance, la cobertura y los errores antes de compartirlo.

## Privacidad y proveedores

```mermaid
flowchart LR
    T[Texto de consulta] --> A[AegisDoc y controles de origen]
    A --> D{Destino autorizado}
    D -->|Local| L[Ollama]
    D -->|Externo| V{Permisos y validación}
    V -->|Aceptado| E[DeepSeek por HTTPS]
    V -->|Rechazado| B[Aviso al usuario]
    D -->|Sin autorización| B
    L --> R[Respuesta]
    E --> R
```

El diagrama describe las consultas al LLM. El saneamiento aplica patrones y puede omitir información sensible por contexto. **Revisa el texto antes del envío.** Mantén en local los expedientes privados, datos personales, credenciales, volcados, capturas e historiales. Conserva `RED_TEAM_ALLOW_PRIVATE_IPS=false` por defecto al consultar APIs externas; cámbialo a `true` únicamente en entornos de laboratorio autorizados (preferiblemente con Ollama local) cuando necesites conservar IPs privadas sin redactar en comandos y salidas técnicas. No publiques `.env`, registros de sesión ni capturas de pantalla con claves. La API procesa fuera del equipo el contenido que se le envía.

Para revisar el filtro sin llamar a ningún proveedor, usa el intérprete del entorno.

```python
from src.privacy.aegisdoc import AegisDoc

resultado = AegisDoc().sanitize("Contacto: persona@example.test")
print(resultado.as_state_update())
```

Más detalles en [proveedores de inferencia](docs/ollama-deepseek.md) y [chat por agente](docs/chat-por-agente.md). Los documentos de fase describen el alcance en el momento de cada entrega.

## Datos y RAG

**ChromaDB** funciona como base vectorial persistente dentro del proyecto. No requiere iniciar un servidor SQL. El catálogo inicial contiene 14 resúmenes de controles seleccionados de ISO/IEC 27001, ISO/IEC 42001, NIST CSF 2.0 y referencias OWASP. Para una auditoría formal consulta las publicaciones originales. El catálogo se puede cargar repetidamente sin duplicar controles.

| Almacenamiento | Contenido y uso |
| --- | --- |
| `data/chroma_db/` | Directorio predeterminado de Chroma, configurable con `CHROMA_PERSIST_DIR`. |
| `semantic_grc` | Controles y documentos para recuperar contexto. |
| `episodic_findings` | Hallazgos que se indexan explícitamente. |
| `procedural_playbooks` | Colección destinada a procedimientos. Su contenido depende de la carga realizada. |
| `grc_e5_614241f622f5_cosine_v1` | Colección auxiliar de E5 con su propia dimensión y métrica. |
| `data/*_sessions.json` | Historial local de los servicios con persistencia. Otros estados pueden durar solo la sesión de Streamlit. |
| `data/dfir_cache/` | Observaciones filtradas por huella y plugin para evitar reprocesar memoria. |
| `outputs/` | Evaluaciones, informes de pruebas, modelos descargados y auditoría según opciones. |

Cerrar un caso en pantalla no garantiza el borrado de archivos, cachés o copias exportadas. Restringe el acceso al directorio, detén la aplicación antes de copiar una base activa y guarda las copias de seguridad fuera del repositorio. Excluye sesiones y evidencias privadas del entrenamiento.

```mermaid
flowchart TD
    Q[Consulta saneada] --> M{RAG_MODE}
    M -->|legacy o hybrid| L[Índice léxico de 1024 dimensiones]
    M -->|e5| E[E5 local de 384 dimensiones]
    M -->|e5_hybrid| L
    M -->|e5_hybrid| E
    L --> K[Ordenación o fusión según el modo]
    E --> K
    K --> C[Controles seleccionados por perfil]
    C --> G[Contexto GRC y referencias del informe]
```

La recuperación aumentada por generación (RAG) busca referencias al responder, sin entrenar de nuevo el LLM. `legacy` conserva el ranking léxico original. `hybrid` reordena por frecuencia, título y códigos. `e5` usa similitud coseno con embeddings multilingües. `e5_hybrid` combina ambas listas. **`RAG_MODE=hybrid` es independiente de `INFERENCE_MODE=hybrid`.**

Ejemplo local que inicializa la base y consulta el catálogo sin usar una clave.

```python
from src.memory.chroma_store import ChromaStore

store = ChromaStore()
store.seed_baseline_controls()
print(store.query_controls("copias de seguridad y restauración"))
```

Para preparar el piloto en un entorno con acceso a red ejecuta `python -m scripts.evaluate_rag_e5 --download --keep-index`. Comprueba `E5_MODEL_DIR=outputs/phase25/model`. E5 utiliza ONNX int8 en CPU y verifica la revisión y las huellas de los pesos y el tokenizador. La evaluación conserva su índice en `outputs/phase26/chroma/` separado de la memoria de uso diario. Para volver a la ruta base configura `RAG_MODE=legacy` y reinicia.

En la [comparativa de RAG](docs/fase-26-rag-e5.md) la fusión acertó la primera referencia en 42 de 45 consultas y rechazó 13 de 13 consultas ajenas. En `full` la cobertura bajó de 95,56 % a 93,33 %. Por eso se mantiene `legacy` como opción inicial.

## Deep Learning experimental

Los pilotos son ayudas para revisión humana. El LLM genera texto, E5 representa textos mediante vectores y los clasificadores o detectores resuelven tareas específicas. Elegir DeepSeek no descarga modelos locales ni habilita estas skills. Revisa [models.yaml](config/models.yaml), el perfil, los permisos de cada skill y la presencia de artefactos antes de interpretar las salidas.

| Experimento | Qué se midió | Resultado registrado |
| --- | --- | --- |
| [Clasificación documental](docs/fase-24-documentos-reales.md) | Generalización de v3 y variantes con documentos externos | 5/12 aciertos para el piloto equilibrado frente a 3/12 para v3. |
| [Corpus multilingüe](docs/fase-25-corpus-multilingue.md) | 200 documentos reales y evaluación independiente con E5 | 24/32 en español y 51/56 en inglés. |
| [GRC y Report](docs/fase-26-1-semantica-grc-report.md) | Correspondencia entre evidencia y control, brechas, coherencia y respaldo de citas | Cuatro comprobaciones opcionales con E5. |
| [AI Safety](docs/fase-27-ai-safety.md) | Coincidencia exacta del conjunto de etiquetas de riesgo | 23/32 casos. F1 macro de 0,7189. |
| [Blue Team](docs/fase-29-anomalias-blue-team.md) | Autoencoder sobre ventanas de 20 eventos con seis características | 336/400 decisiones correctas. Sensibilidad de 74,5 % y 6,5 % de falsos positivos entre las ventanas normales. |
| [Red Team](docs/fase-31-calidad-red-team.md) | Claridad de recomendaciones de remediación | 17/20 aciertos, dos abstenciones y un error. |

Las 452 decisiones de los tres últimos pilotos corresponden a tareas distintas con casos controlados. Sumar aciertos ocultaría diferencias entre clasificación multietiqueta, detección de anomalías y abstención. Los resultados históricos no estiman por sí solos el rendimiento en producción. Para reproducirlos revisa primero las fuentes, licencias, particiones y requisitos de cada fase. Separa entrenamiento, calibración y prueba por documento de origen.

```bash
python -m src.main classify-document --profile full
python -m scripts.check_semantic_skills
python -m scripts.evaluate_pilots --json
python -m scripts.check_dl_observability
python -m scripts.benchmark_dl
```

En Linux también puedes ejecutar `bash scripts/linux.sh evaluate`. Revisa si cada piloto ejecutó el modelo, se abstuvo o utilizó el mecanismo de respaldo. Una ejecución con respaldo no valida los pesos. Si faltan recursos, consulta la guía del piloto antes de habilitarlo. Para regresar a la base desactiva las skills experimentales, restaura la configuración de modelos y usa `legacy`.

## Verificación

El diagnóstico de perfil comprueba el entorno. La suite automatizada comprueba contratos, servicios, privacidad, interfaces y regresiones. La prueba manual con el proveedor confirma por separado la conectividad y la respuesta. Ejecuta las verificaciones desde la raíz con datos de prueba.

```powershell
# Windows
.\.venv\Scripts\python.exe -m src.main check --profile full
.\.venv\Scripts\python.exe -m pytest -q -ra --tb=short --junitxml=outputs/quality/results.xml
.\.venv\Scripts\python.exe -m scripts.verify_delivery outputs/quality/results.xml
```

```bash
# Linux
bash scripts/linux.sh check
bash scripts/linux.sh test
```

Revisa las pruebas omitidas y sus motivos, especialmente las que necesitan muestras opcionales. Para documentar una entrega registra el commit, la distribución, la versión de Python, el perfil, el proveedor, las pruebas ejecutadas y las omisiones. Evita incluir claves o evidencias personales en los reportes.

### Observabilidad

La auditoría documental se controla con `document_audit` en [logging.yaml](config/logging.yaml). Está desactivada inicialmente. Tras un cambio reinicia la aplicación. El registro local `outputs/observability/document.jsonl` rota a los 5 MiB y conserva hasta tres copias anteriores con los valores de la plantilla.

```bash
python -m src.observability.metrics
python -m src.observability.metrics --dl --recent 5
```

Comprueba volumen de ejecuciones, fallos, uso del mecanismo de respaldo y latencia p95 por modelo. Una auditoría desactivada o sin eventos deja las métricas sin datos. La medición de rendimiento se interpreta junto con el hardware, el tamaño del lote y el estado de la caché.

### Problemas frecuentes

| Síntoma | Comprobación |
| --- | --- |
| `uv sync --locked` falla | Verifica que `pyproject.toml` y `uv.lock` pertenezcan al mismo commit. Con `--no-build` se requieren paquetes binarios compatibles con la plataforma. |
| Falta un módulo | Comprueba `python -c "import sys; print(sys.executable)"` y usa el intérprete del entorno correcto. |
| Streamlit abre en el sistema equivocado | Abre la URL en el mismo equipo o invitado donde se inició el proceso. Si el puerto está ocupado, usa `--server.port 8502` en la ejecución directa. |
| DeepSeek figura sin configurar | Revisa el selector, `ALLOW_EXTERNAL_API`, el modelo, la clave y posibles variables del proceso que sobrescriben `.env`. Reinicia la sesión. |
| La comprobación pasa y la consulta falla | Comprueba conectividad, saldo, modelo y autorización de la cuenta. Revisa el mensaje sin divulgar la clave. |
| Ollama no responde | Comprueba el servicio, la URL y el nombre exacto del modelo con `ollama list`. |
| Faltan controles o resultados E5 | Revisa el directorio de Chroma, el modo RAG, las huellas y la ruta de los pesos. Prueba el mismo texto con `legacy`. |
| El análisis de memoria queda incompleto | Verifica la disponibilidad de símbolos, plugins y permisos de lectura. Consulta `DFIR_SYMBOLS_DIR` y `--memory-symbols`. |

## Documentación técnica por fase

El [directorio de documentación](docs/) reúne las decisiones de arquitectura y los resultados históricos. Los siguientes enlaces permiten reproducir entregas concretas. Sus cifras y configuraciones corresponden a cada fase.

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

La [fase 35](docs/fase-35-linux.md) documenta el lanzador Linux y la validación Debian bajo WSL. La prueba posterior del autor en Canaima con DeepSeek amplía la evidencia funcional disponible.

## Hoja de ruta

Próximas líneas de trabajo propuestas, sujetas a validación y priorización.

| Prioridad | Trabajo previsto | Cómo comprobar el avance |
| --- | --- | --- |
| 1\. Canaima Linux | Formalizar la prueba funcional con una matriz de versiones, recursos y proveedores. Incluir instalación limpia, reinicio y persistencia en máquina virtual y equipo físico. | Publicar resultados reproducibles, duración, consumo de RAM y omisiones por plataforma. |
| 2\. Instalación y soberanía | Preparar una distribución local con dependencias verificadas, modelos autorizados y guía de operación sin conexión. | Repetir una demostración sin red después del aprovisionamiento. |
| 3\. Privacidad y trazabilidad | Ampliar pruebas de redacción y de selección de destino en chats y flujos documentales. Documentar retención y eliminación de datos locales. | Verificar con datos ficticios los rechazos, las confirmaciones y el proveedor efectivo. |
| 4\. RAG y calidad documental | Ampliar fuentes autorizadas en español, casos sin respuesta y conjuntos de prueba independientes. | Comparar cobertura, precisión de citas, latencia y consumo con la línea base en ambos perfiles. |
| 5\. Modelos especializados | Calibrar los pilotos con muestras representativas y ampliar la evaluación de AegisDoc y Cloud Sec. | Publicar falsos positivos, sensibilidad, abstenciones y criterios de activación por tarea antes de cambiar los valores predeterminados. |

## Propiedad Intelectual y Licencia

Copyright (c) 2026 Victor Gabriel Rojas Garcia. Todos los derechos reservados.

**SovereignSec AI** es software propietario. Este repositorio se comparte únicamente con fines de evaluación técnica y demostración. No se autoriza su uso comercial, copia ni redistribución sin permiso escrito del autor. Consulta el archivo [LICENSE](LICENSE) para más detalles.