# Fase 4 · Servicios de aplicación y persistencia de sesiones

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `5ae02f89c728c1e0072735bdc556cce69680b83d`

## Qué cambia

Las cuatro vistas conservan los controles, la selección de conversaciones y el estado transitorio en Streamlit. El acceso a archivos pasa por una capa común. La composición de informes de GRC y Report también se separó de la lógica de los agentes.

| Módulo | Responsabilidad |
|---|---|
| [SessionStore](../src/memory/session_store.py) | Leer y validar la estructura JSON, importar archivos anteriores y publicar escrituras atómicas. |
| [SessionService](../src/services/session_service.py) | Seleccionar el archivo por área, recuperar historiales, conservar la sesión activa o más reciente y serializar resultados. |
| [report_service](../src/services/report_service.py) | Ordenar por severidad y componer los informes Markdown de GRC y Report con sus respectivas secciones y referencias. |
| [app.py](../src/ui/app.py) | Mostrar los errores de almacenamiento en la pestaña afectada y continuar renderizando las demás. |

Los agentes siguen saneando los hallazgos, invocando las skills documentales y entregando `final_report_md`. Se conserva la importación de `_literal` desde `report_agent.py` por compatibilidad con un consumidor existente. Los servicios nuevos no importan Streamlit. La lógica de casos de `blue_team_case.py` sigue intacta para la fase 5.

## Datos locales y migración

La raíz de datos se resuelve desde el proyecto. Los destinos quedan en `data/sessions/`, excluido por `.gitignore`. Se mantienen los nombres y formatos de los archivos.

| Archivo | Recuperación y conservación |
|---|---|
| `ai_safety_sessions.json` | Usa `active_id` y conserva los mensajes, nombres de adjuntos y último resultado. |
| `grc_sessions.json` | Usa `active_id`, restaura los artefactos y adapta el resultado al perfil en uso. |
| `blue_team_sessions.json` | Formato versión 1, selección por fecha de actualización y límite de 30 conversaciones al guardar. La evidencia de trabajo permanece en memoria. |
| `red_team_sessions.json` | Formato versión 1, selección por fecha de actualización y límite de 30 conversaciones al guardar. |

1. Si el destino existe, tiene prioridad. No se mezclan historiales de las dos rutas.
2. Si falta, se busca el archivo del mismo nombre en `data/`. Se valida el contenido y se copia sin cambiar los bytes ni eliminar el origen. Si faltan ambos, la vista puede crear una sesión inicial.
3. Cada guardado valida el formato existente. La nueva versión pasa por un archivo temporal único en el mismo directorio, sincronización, comparación de bytes y sustitución atómica. El bloqueo se limita al proceso local.
4. Un JSON ilegible, con claves duplicadas o de versión no compatible provoca un error. No se reemplaza por un archivo vacío ni se recurre a una copia anterior de forma silenciosa.

En este equipo se copiaron y reabrieron los cuatro historiales. Se verificaron los identificadores de sesión, la selección activa y la igualdad de hashes SHA-256 entre cada origen y destino al migrar. Los originales se conservaron. En otras instalaciones la importación ocurre al cargar cada historial. Las instalaciones que iniciaban Blue Team o Red Team desde otro directorio deben tener en cuenta que los archivos anteriores se buscan en la raíz de datos del proyecto.

### Privacidad y recuperación

Los JSON son locales y no están cifrados. La migración conserva el contenido existente. El saneamiento de títulos, ámbito y mensajes de GRC y AI Safety se aplica durante la carga y guardado por el servicio. Esto no equivale a anonimizar todos los campos de los cuatro archivos. El original de AI Safety ya estaba versionado en Git y sigue estándolo. La regla nueva protege la carpeta de destino, sin alterar el historial del repositorio.

Los originales dejan de actualizarse. Para recuperar una sesión, cerrar las instancias que escriban en ella, respaldar el archivo vigente y validar la copia elegida antes de restaurarla en `data/sessions/`. Si se vuelve al código anterior, usar una copia actualizada en la ruta anterior para no perder cambios posteriores a la migración. El almacén no fusiona actualizaciones simultáneas de diferentes procesos o pestañas con copias desactualizadas.

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| [Fase 3](fase-3-skills-documentales.md) | 250 | 247 | 0 | 3 | 51,53 s |
| Unitarias e integración | 75 | 75 | 0 | 0 | 3,67 s |
| Fase 4 completa | 271 | 268 | 0 | 3 | 52,33 s |

Los informes JUnit conservan los 250 identificadores previos y sus resultados. Las tres omisiones corresponden a las mismas muestras externas opcionales de ELF, imagen de equipo y memoria. Se añadieron 21 casos en [pruebas de almacenamiento](../tests/unit/test_session_store.py) y [pruebas del servicio](../tests/integration/test_session_service.py). Cubren migración, prioridades de lectura, persistencia, saneamiento, un reemplazo fallido, archivos inválidos, retención y aislamiento de una pestaña con historial dañado.

Se comparó además el Markdown antes y después de extraer el servicio de informes. Los ocho ejemplos dieron el mismo SHA-256 en GRC y Report para los perfiles lite y full, con y sin hallazgos, sin proveedor de inferencia.

La suite completa se ejecutó sobre una exportación limpia del commit base con los cambios de código y pruebas superpuestos. Los historiales reales no se usaron como datos de prueba. Para reproducir en una copia aislada con el entorno virtual del proyecto:

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest tests/unit tests/integration -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase4.xml
```
