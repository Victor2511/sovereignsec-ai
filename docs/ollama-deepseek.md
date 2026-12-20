# Ollama y DeepSeek en SovereignSec AI

Base `ca5698d`, después de la fase 35. El cliente ya admitía Ollama por loopback y una API HTTPS compatible. La nueva pestaña **Consulta pública** permite elegir el proveedor de cada consulta sin reconfigurar las sesiones de otros usuarios. La CLI ofrece la misma separación.

## Canaima en VirtualBox

Desde la raíz, copia `.env.example` a `.env` si aún no existe. Si ya tienes un archivo, edita las entradas existentes sin duplicarlas. Para una VM sin Ollama, configura estas variables y completa la última línea solo en tu equipo.

```dotenv
PROFILE=lite
LLM_PROVIDER=deepseek
ALLOW_EXTERNAL_API=true
DEEPSEEK_MODEL=deepseek-flash
DEEPSEEK_API_KEY=
```

En Linux puedes restringir el archivo con `chmod 600 .env`. Evita incluirlo en capturas, carpetas compartidas o copias de la VM. Git ignora `.env` y sus variantes locales, con excepción de la plantilla. Una variable exportada en el proceso tiene prioridad sobre el archivo. Reinicia la aplicación tras cambiar el proveedor.

Desde Debian o Canaima con el [entorno Linux](fase-35-linux.md) preparado, ejecuta

```bash
bash scripts/linux.sh cli public-llm --provider deepseek --check
bash scripts/linux.sh ui
```

La comprobación valida la configuración local sin enviar peticiones. No acredita que la clave sea válida, haya saldo o exista conectividad. Abre **Consulta pública**, selecciona DeepSeek, escribe una pregunta de carácter público y confirma el envío. Una prueba sencilla es pedir «Resume en tres puntos para qué sirve una política de conservación documental». Solo el envío contacta con el proveedor y puede generar un cargo.

En Windows se puede usar el mismo archivo de configuración con el entorno del proyecto activo.

```powershell
python -m src.main public-llm --provider deepseek --check
python -m streamlit run src/ui/app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Para consultar desde terminal, ejecutar una de las siguientes órdenes y escribir la pregunta cuando se solicite. También se acepta texto por la entrada estándar.

```bash
python -m src.main public-llm --provider ollama
python -m src.main public-llm --provider deepseek --confirm-public
```

## Modalidades

| Modalidad | Configuración | Comportamiento |
|---|---|---|
| Local | `LLM_PROVIDER=ollama`, `ALLOW_EXTERNAL_API=false` | Ollama atiende las consultas de los agentes en el equipo. El envío externo queda bloqueado. |
| Mixta | `LLM_PROVIDER=ollama`, `ALLOW_EXTERNAL_API=true` y clave | Los agentes conservan Ollama y el usuario puede elegir DeepSeek en Consulta pública. |
| VM sin Ollama | `LLM_PROVIDER=deepseek`, `ALLOW_EXTERNAL_API=true` y clave | DeepSeek aparece seleccionado en Consulta pública. Las solicitudes internas, confidenciales o forenses de los agentes siguen bloqueadas para la nube. Los agentes mantienen las funciones locales disponibles y pueden informar de inferencia no disponible. |

Para Ollama se conservan `OLLAMA_BASE_URL`, `OLLAMA_MODEL_LITE` y `OLLAMA_MODEL_FULL`. El modelo debe estar instalado en el servidor local de la máquina que ejecuta el MVP. En una VM, localhost corresponde al invitado. La selección de la pestaña no modifica esos valores ni el proveedor general del grafo. El RAG, los embeddings y los pilotos de Deep Learning siguen siendo locales.

## Flujo de datos y límites

```text
Consulta pública (CLI / Streamlit)
  └─ Proveedor elegido para esta petición
     ├─ Ollama → AegisDoc → loopback → respuesta
     └─ DeepSeek → permiso global + confirmación → AegisDoc
        ├─ datos sensibles detectados → bloqueo local
        └─ texto público → HTTPS al servicio oficial → respuesta
```

El [servicio](../src/services/public_llm.py) solo toma el texto escrito en esa consulta, hasta 6.000 caracteres. No adjunta archivos, contexto RAG, historiales ni el estado de agentes. La pestaña muestra texto plano y no guarda la respuesta en los historiales del MVP. AegisDoc aplica detección por patrones. La revisión humana del origen público sigue siendo necesaria. No incluyas información privada aunque no contenga identificadores obvios.

La [integración](../src/intelligence/llm/provider.py) dirige la clave dedicada a `https://api.deepseek.com/chat/completions` con autenticación Bearer. Utiliza un máximo de 2.048 tokens de salida, sin streaming y con el [modo de razonamiento desactivado](https://api-docs.deepseek.com/guides/thinking_mode/). No sigue redirecciones ni cambia de proveedor al fallar. El usuario puede ver errores de autenticación, saldo o límite de peticiones sin mostrar el cuerpo del error remoto.

La [documentación de DeepSeek](https://api-docs.deepseek.com/) indica que `deepseek-flash` corresponde a V4.1-Flash-1214 en la fecha de revisión. El alias puede cambiar de versión. También se admite `deepseek-v4-pro`. En la configuración oficial anterior se admite la base terminada en `/v1`, la clave `EXTERNAL_API_KEY` con proveedor y destino oficiales y el modelo histórico `deepseek-chat`, que se actualiza a Flash. Un destino externo personalizado queda fuera del selector dedicado.

## Validación

```bash
python -m pytest -q tests/test_llm_client.py tests/integration/test_public_llm.py
```

En Windows pasaron 604 pruebas y en Debian bajo WSL pasaron 605. La diferencia corresponde a la prueba adicional de Bash. En ambos entornos se omitieron tres casos por falta de muestras opcionales ELF, AD1 y VMEM. La verificación de entrega pasó para lite y full.

Las pruebas emplean credenciales ficticias, HTTP simulado y Streamlit AppTest. Comprueban aislamiento del texto entre proveedores, consentimiento, restricciones de origen, destino HTTPS, rechazo de redirecciones, selección de modelo y manejo de errores. No se hizo una consulta facturable ni se validó una clave real. Queda pendiente la verificación nativa en Canaima.
