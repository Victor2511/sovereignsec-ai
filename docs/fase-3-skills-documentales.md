# Fase 3 · Skills documentales de GRC y Report

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `504a96a3c95a40632bdeed08b46e3e044045e933`

## Resultado visible

El informe independiente de GRC y el informe final de Report incluyen **Hallazgos prioritarios** en el resumen ejecutivo cuando hay títulos disponibles y permiso de resumen. La lista conserva el orden de severidad del informe y la numeración de sus secciones de detalle. Por ejemplo, para dos hallazgos ordenados por severidad:

> - Hallazgo 1 · Registro pendiente
> - Hallazgo 2 · Revisión anual

El resumen es extractivo. Selecciona hasta tres títulos no vacíos y normaliza espacios. Los números remiten al detalle del mismo informe, no a fuentes externas. Los empates conservan el orden de los hallazgos. El conteo queda como metadato y no añade ruido al informe.

## Integración

1. Cada agente sanea los hallazgos con AegisDoc y conserva su flujo previo de consulta e inferencia. Después de ordenar los resultados invoca `enrich_document` en [el adaptador documental](../src/agents/_document_skills.py).
2. `AgentRuntime.document_skills` carga el ejecutor en el primer uso. GRC y Report comparten la misma configuración mientras utilicen ese runtime. La identidad viene del código de cada agente y el perfil de `runtime.profile.name`.
3. El adaptador consulta permisos y pasa exclusivamente los títulos saneados a las skills autorizadas. Cada operación pasa por `SkillExecutor.execute`, que vuelve a comprobar el contexto y los permisos. No hay acceso al estado completo, archivos, historial ni proveedores desde estas dos skills.
4. Los resultados se escriben en la copia de `artifacts` de cada agente. Se retiran las claves propias anteriores antes de calcular los resultados. Los títulos se escapan al incorporarlos a Markdown.
5. En la interfaz de GRC, `generate_report=True` produce el informe directamente. En LangGraph, `generate_report=False` produce los artefactos de GRC y Report calcula los suyos sobre la lista definitiva. Solo se inserta una sección de prioridades en el informe final.

| Skill | Claves de artifacts | Contenido |
|---|---|---|
| `shared.summarize` | `grc_summary`, `report_summary` | Texto plano con referencias ordinales. La clave se omite si no hay títulos útiles. |
| `shared.word_count` | `grc_title_word_count`, `report_title_word_count` | Total de palabras de todos los títulos, incluidas las que no entran en el resumen. Se almacena como cadena por compatibilidad con SecurityState. |

## Configuración y límites

Ambas capacidades están habilitadas para GRC y Report en `lite` y `full`. Los demás agentes no reciben permisos. El resumen funciona sin inferencia y complementa la síntesis asistida existente. No cambian los nodos, las firmas públicas, el contrato de estado ni el número de llamadas al LLM.

Para desactivar una capacidad globalmente, cambiar su campo `enabled` en [skills.yaml](../config/skills.yaml). Para retirarla de un solo agente, quitarla de su lista en [agents.yaml](../config/agents.yaml). Crear un runtime nuevo para aplicar el cambio. Un catálogo válido sin permisos conserva el informe base. Una configuración inválida interrumpe la carga con `SkillConfigError`. No se ejecutan skills por una vía alternativa.

## Pruebas

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| [Fase 2](fase-2-registro-permisos.md) | 241 | 238 | 0 | 3 | 50,93 s |
| Unitarias e integración | 54 | 54 | 0 | 0 | 1,53 s |
| Fase 3 completa | 250 | 247 | 0 | 3 | 51,53 s |

Los 241 identificadores anteriores conservan su resultado en la comparación de informes JUnit. Las omisiones corresponden a las mismas muestras externas opcionales de ELF, imagen de equipo y memoria.

Los [nueve casos nuevos](../tests/integration/test_document_skills.py) cubren ambos perfiles, referencias al detalle, privacidad, operación sin inferencia, permisos distintos, desactivación, limpieza de resultados anteriores y catálogo inválido. Se actualizó la expectativa del catálogo por defecto y se ampliaron las pruebas del grafo para comprobar los artefactos de ambos agentes y una única sección de prioridades. La prueba de GRC independiente invoca la función que usa la interfaz, sin automatizar una descarga real desde el navegador.

Se ejecutó la suite sobre una exportación limpia del commit base con los cambios de código, configuración y pruebas superpuestos y verificados por hash. Para repetir en una copia aislada de esta fase con el entorno virtual del proyecto activo:

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest -q tests/unit tests/integration --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase3.xml
```

La extracción de servicios de la fase 4 queda pendiente.
