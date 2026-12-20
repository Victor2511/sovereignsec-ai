# Fase 35.1 · Ollama y DeepSeek en el grafo de siete agentes

Base `89aacd6`. El modo local mantiene cinco pestañas. DeepSeek e Híbrido ofrecen siete con [chat por agente](chat-por-agente.md). El selector **Inferencia de los agentes** está en la parte superior. El análisis conjunto se ejecuta en **GRC Líder → Análisis documental con los siete agentes** y utiliza el grafo LangGraph de la aplicación. La pestaña independiente de consulta pública se retiró.

## Primera prueba en Windows

En la copia de trabajo se preparó `.env` con permiso de API externa, modo local inicial y la clave vacía. Pega la clave únicamente en la línea `DEEPSEEK_API_KEY=`. En una instalación nueva, copia [la plantilla](../.env.example) a `.env` sin reemplazar un archivo existente. Configura estas variables una sola vez. La plantilla mantiene la autorización desactivada para nuevas instalaciones.

```dotenv
INFERENCE_MODE=local
LLM_PROVIDER=ollama
ALLOW_EXTERNAL_API=true
DEEPSEEK_MODEL=deepseek-flash
DEEPSEEK_API_KEY=
```

Con el entorno Python del proyecto activo, desde la raíz, ejecuta

```powershell
python -m src.main public-llm --provider deepseek --check
python -m streamlit run src/ui/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

El primer comando valida la configuración sin consultar el saldo ni verificar la credencial con el proveedor. Reinicia Streamlit si ya estaba abierto. Elige **DeepSeek**, entra en GRC Líder y abre el análisis documental. Como ejemplo puedes pegar «La política exige registrar cada revisión documental y conservar el acta durante un año». Confirma el origen público y pulsa **Ejecutar los siete agentes**. Una ejecución puede generar **hasta siete solicitudes facturables**. Revisa las respuestas y descarga el informe Markdown.

## Modos de inferencia

| Modo inicial | Notas públicas autorizadas | Sin autorización o con información protegida |
|---|---|---|
| `local` | Ollama del perfil activo | Ollama y reglas locales |
| `hybrid` | DeepSeek tras los controles de privacidad | Ollama para notas privadas o bloqueadas en la revisión inicial. Si Aegis detecta información sensible en la revisión posterior se bloquea el envío y quedan los resultados locales. |
| `cloud` | DeepSeek sin requerir Ollama | Sin envío externo. El formulario requiere autorización y los agentes conservan sus funciones locales. |

El selector de Streamlit tiene prioridad para la sesión actual, sin modificar el archivo ni las sesiones de otros usuarios. El argumento `--mode` solo afecta a la ejecución de la CLI. Si falta `INFERENCE_MODE`, se conserva la preferencia de `LLM_PROVIDER`. Las variables del proceso prevalecen sobre `.env`. Los modelos de Ollama se eligen con `OLLAMA_MODEL_LITE` y `OLLAMA_MODEL_FULL`.

El modo híbrido decide según el origen y la autorización. Un fallo de red, saldo o credenciales no genera reintentos con otro proveedor. El informe marca los análisis no disponibles. Los chats de casos, los flujos de laboratorio, la clasificación de identidades, los adjuntos, los registros y las evidencias forenses quedan fuera de la ruta externa. En una VM sin Ollama estos flujos pueden funcionar sin asistencia generativa.

## CLI y Linux

Para analizar un archivo público UTF-8 de texto o Markdown con el grafo completo, usar

```bash
python -m src.main run --profile lite --mode cloud --kind notes --evidence-file politica.txt --confirm-public
```

Con el [lanzador Linux](fase-35-linux.md), después de instalar el proyecto y preparar el archivo de entorno dentro de la máquina virtual, usar

```bash
bash scripts/linux.sh cli public-llm --provider deepseek --check
bash scripts/linux.sh ui
bash scripts/linux.sh cli run --profile lite --mode hybrid --kind notes --evidence-file politica.txt --confirm-public
```

En híbrido, omite `--confirm-public` para mantener el documento en Ollama. Se conserva el comando anterior `public-llm` para comprobaciones y consultas individuales por terminal. El archivo `.env` no se incluye en Git y debe configurarse también en la VM. En Linux puedes restringirlo con `chmod 600 .env`. Evita compartirlo mediante carpetas sincronizadas, capturas o imágenes de la VM.

## Arquitectura y protección

```mermaid
flowchart TD
    UI[Selector global o CLI] --> G[Grafo LangGraph]
    G --> A[AegisDoc local]
    A --> P{Modo, origen y permiso}
    P -->|Privado o local| L[Ollama o reglas locales]
    P -->|Notas públicas aprobadas| D[DeepSeek por HTTPS]
    L --> R[Resultados saneados por agente]
    D --> R
    R --> F[Informe Markdown local]
```

La [política](../src/intelligence/llm/routing.py) se fija antes de ejecutar las ramas del [grafo](../src/graph/workflow.py). Cada agente recibe una tarea documental distinta. Aegis revisa privacidad, Blue Team revisa conservación y respuesta defensiva, Red Team revisa claridad de medidas correctivas, Cloud Sec revisa responsabilidades, AI Safety revisa supervisión, GRC identifica obligaciones y Report redacta una síntesis. Las reglas y skills continúan ejecutándose localmente.

En la revisión documental conjunta se construye un mensaje por agente con la tarea fija y las notas autorizadas, hasta 6.000 caracteres. No se incorporan el alcance, los hallazgos, la memoria de sesiones, los controles recuperados ni las respuestas de otros agentes. Cada solicitud se revisa otra vez en el cliente y la respuesta se sanea antes del informe. La síntesis del modelo se basa en el documento. La consolidación de las siete aportaciones ocurre localmente. La detección automática puede equivocarse. Verifica siempre que el texto sea público y esté autorizado para su envío.

La [integración](../src/intelligence/llm/provider.py) usa el servicio oficial HTTPS, sin redirecciones, con un máximo de 2.048 tokens de salida por llamada. Admite `deepseek-flash` y `deepseek-v4-pro`. Las configuraciones oficiales anteriores con `EXTERNAL_API_KEY`, base oficial y `deepseek-chat` mantienen compatibilidad mediante el alias Flash. Consulta la [documentación del proveedor](https://api-docs.deepseek.com/) para revisar los modelos disponibles.

## Verificación de la fase 35.1

| Entorno | Aprobadas | Omitidas | Fallidas |
|---|---:|---:|---:|
| Windows | 623 | 3 | 0 |
| Debian 13.5 en WSL | 624 | 3 | 0 |

La diferencia corresponde a la prueba del lanzador Bash en POSIX. Se omitieron las muestras opcionales ELF, AD1 y VMEM. Pasaron Ruff, pip check, la validación de entrega en ambos perfiles y la revisión de cambios con Git. La suite inicial reveló una regresión en la creación del cliente y una advertencia incorrecta de configuración. Ambas se corrigieron antes de repetir la suite.

La prueba integral de Streamlit recorrió el selector, el formulario de GRC, siete solicitudes HTTP simuladas y la descarga disponible. Se verificaron los perfiles secuencial y paralelo, el bloqueo de datos sensibles, el aislamiento entre sesiones y la ausencia del alcance y los controles privados en las solicitudes. Se utilizaron credenciales ficticias. La API real y Canaima nativo quedan pendientes.

```bash
python -m pytest -q tests/integration/test_agent_routing.py tests/integration/test_public_llm.py tests/test_llm_client.py
python -m pytest -q -ra --tb=short --junitxml=outputs/quality/phase351.xml
python -m scripts.verify_delivery outputs/quality/phase351.xml
```
