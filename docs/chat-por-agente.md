# Chat de DeepSeek por agente

## Uso en Streamlit

1. Selecciona **DeepSeek** en **Inferencia de los agentes**. Aparecen siete pestañas, una por agente.
2. Abre la pestaña de tu interés y marca la autorización para enviar texto público. La autorización pertenece a ese chat.
3. Escribe una pregunta y pulsa Intro. Cada envío aceptado genera una petición al proveedor y puede consumir saldo. Cambiar de agente o de modo no inicia consultas.
4. Para empezar de nuevo pulsa **Nuevo chat**. Se borra ese hilo del estado de la sesión y se retira su autorización. Esta acción no borra datos que el proveedor ya haya procesado.

En **Híbrido**, Blue Team, Red Team, AI Safety y GRC conservan sus vistas locales al entrar. Activa **Conversar con DeepSeek** en la pestaña deseada. AegisDoc conserva el anonimizador local bajo su chat. Cloud Sec y Report tienen pestañas propias en los modos que admiten nube. En **Ollama local** se mantienen las cinco pestañas originales.

**Mostrar herramientas y sesiones locales** permite acceder a los controles anteriores en la misma pestaña. El historial de casos y los adjuntos no se pasan al chat de DeepSeek. El flujo conjunto de siete agentes sigue disponible en GRC Líder.

## Configuración y árbol de archivos

```text
sovereignsec_ai/
├── .env                                 Configuración privada de este equipo
├── .env.example                         Plantilla sin credenciales
├── src/
│   ├── ui/
│   │   ├── app.py                       Pestañas y selección de vista
│   │   ├── inference.py                 Selector global y análisis conjunto
│   │   └── agent_chat.py                Conversación, consentimiento y reinicio
│   ├── services/
│   │   ├── agent_chat.py                Especialidades defensivas y respuestas
│   │   └── public_llm.py                Selección y validación del cliente
│   ├── intelligence/llm/
│   │   ├── routing.py                   Modo de inferencia de la sesión
│   │   ├── client.py                    Mensajes, contexto y transporte HTTP
│   │   └── provider.py                  Destino oficial y configuración del modelo
│   └── privacy/
│       └── aegisdoc.py                  Clasificación y saneamiento local
└── tests/integration/
    └── test_agent_chat.py               Pruebas HTTP simuladas y Streamlit
```

Para la configuración habitual basta con editar `.env`. La [guía del proveedor](ollama-deepseek.md) explica las variables y el arranque en cada sistema. Se reutilizan `DEEPSEEK_API_KEY`, `DEEPSEEK_MODEL` y `ALLOW_EXTERNAL_API`. Si prefieres abrir la aplicación en modo híbrido, establece `INFERENCE_MODE=hybrid` y reinicia Streamlit.

## Conversación y privacidad

Cada agente conserva hasta veinte intercambios en la memoria de la sesión de Streamlit. El nuevo chat no escribe en los archivos de sesiones del MVP. Recargar o cerrar la sesión puede hacer que se pierda la conversación.

El mensaje actual admite hasta 6.000 caracteres. Para preguntas de seguimiento se adjuntan como máximo los tres últimos intercambios de ese agente, con un presupuesto adicional de 6.000 caracteres. El cliente vuelve a comprobarlos con AegisDoc. Si un par es sensible o excede el presupuesto, se omiten ese par y los anteriores. Se sanea la respuesta antes de mostrarla como texto plano. La revisión automática puede fallar, así que envía únicamente información pública.

La conversación admite consultas defensivas y educativas. Por ejemplo, Red Team puede explicar el impacto y las medidas correctivas de un hallazgo público. AI Safety puede tratar evaluación de riesgos y supervisión humana. Los chats no reciben herramientas, archivos, registros ni acceso al grafo de casos. No hay reenvío automático a otro proveedor si se produce un error.

## Verificación

Pasaron 632 pruebas en Windows y 633 en Debian bajo WSL. En ambos entornos se omitieron tres casos por falta de las muestras opcionales ELF, AD1 y VMEM. La validación de entrega pasó en ambos perfiles. Los nueve casos nuevos usan HTTP simulado y Streamlit AppTest. Se comprobaron las siete especialidades, el rechazo de mensajes sin consentimiento o sensibles, el aislamiento de conversaciones y el reinicio de un hilo. No se consumió saldo. La conexión real de esta nueva interfaz y Canaima nativo quedan pendientes.

```bash
python -m pytest -q tests/integration/test_agent_chat.py
```
