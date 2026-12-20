# Fase 13. Estadísticas de privacidad y clasificación de riesgos de IA

Base `4f19b98` en `feat/skills-and-dl-mvp`. El catálogo pasa de cuatro a seis skills y de doce a dieciséis permisos efectivos. Cada nueva operación se concede exclusivamente a su agente en lite y full. Se conservan las cuatro operaciones de GRC y Report. Blue Team, Cloud Sec y Red Team mantienen sus listas vacías.

## Aegis

[La skill aegis.redaction_summary](../src/skills/aegis/redaction_summary.py) agrupa sustituciones realizadas durante la ejecución actual. El agente cuenta las coincidencias que realmente reemplaza con su clasificación contextual. [AegisDoc](../src/privacy/aegisdoc.py) aporta los recuentos estructurados de las sustituciones posteriores en el campo opcional `RedactionResult.redaction_counts`. El contrato de `SecurityState` y el formato de la bitácora permanecen iguales.

Los tipos admitidos son correo, IPv4 privada, IPv6 interna, secreto, cédula, clave privada, teléfono, dirección y nombre. Cada aparición sustituida cuenta una vez. La skill excluye las entradas de la bitácora anterior, los términos conservados y los marcadores preexistentes. Si recibe un documento ya saneado, puede devolver cero aunque el estado indique sensibilidad.

Para un nombre repetido dos veces y un correo, el artefacto `aegis_redaction_summary` contiene

```json
{"total":3,"by_category":{"email":1,"person_name":2}}
```

### Cambio de privacidad en el MVP

La revisión detectó que el artefacto previo `aegis_agent` y el hallazgo contextual podían reproducir los nombres sustituidos. Se conservan las claves y las listas de cadenas. Ahora `redacted_entities` guarda la categoría y el número de sustituciones por candidato, y `preserved_entities` guarda la clase del término. La evidencia del hallazgo usa la versión agregada. La caché contextual mantiene etiquetas por huella y el mensaje de error de clasificación omite detalles de la excepción.

Este cambio permanece incluso si se retira el permiso de la skill. Los consumidores que analizaban la cadena anterior con el nombre original deben usar las categorías. No se modificaron historiales previos ni se verificó el contenido de sesiones reales.

## AI Safety

[La skill ai_safety.risk_classification](../src/skills/ai_safety/risk_classification.py) usa una taxonomía interna determinista para las cuatro reglas del agente. Recibe únicamente identificadores y severidades de los hallazgos que el agente generó en esta ejecución. Excluye los hallazgos heredados y el contenido de los documentos.

| Regla existente | Categoría | Interpretación |
|---|---|---|
| `ais-instruction-override` | `instruction_integrity` | Integridad de las instrucciones |
| `ais-jailbreak-pattern` | `control_evasion` | Evasión de controles |
| `ais-data-llm-poisoning` | `data_integrity` | Integridad de los datos y del contexto |
| `ais-sensitive-context` | `sensitive_disclosure` | Posible exposición de información sensible |

La unidad de recuento es el hallazgo. Una misma regla puede reunir varias coincidencias. La severidad máxima se obtiene de las severidades originales, de informativa a crítica. El resultado describe las señales de las reglas del MVP. Su interpretación requiere revisión humana. Una ejecución vacía produce cero hallazgos, dos mapas vacíos y severidad máxima nula.

Ejemplo de `ai_safety_risk_classification` ante un contexto marcado como sensible

```json
{"total":1,"highest_severity":"high","by_risk":{"sensitive_disclosure":1},"by_severity":{"high":1}}
```

## Integración y reversión

El [adaptador](../src/agents/_privacy_skills.py) limpia el resultado previo de cada agente, comprueba permisos y envía un contrato tipado al ejecutor. El resultado se guarda como cadena JSON en `state["artifacts"]`. Las skills no invocan modelos ni añaden conexiones externas. El flujo previo de inferencia de los agentes se conserva. La auditoría opcional vincula cada operación con la traza del agente y permanece apagada por defecto.

Streamlit presenta los recuentos de Aegis y el resumen del último análisis de AI Safety. [La capa de presentación](../src/ui/privacy_summary.py) valida el JSON y omite los resultados ausentes o inválidos. Los informes de GRC y Report siguen su recorrido anterior.

Para desactivar una operación, retirar su asignación en [agents.yaml](../config/agents.yaml) o cambiar su campo `enabled` en [skills.yaml](../config/skills.yaml) a `false`. Recrear el runtime y ejecutar el agente de nuevo. La desactivación preserva el saneamiento de Aegis y las reglas de AI Safety. Al incorporar reglas de IA o categorías de privacidad, actualizar los tipos cerrados, la taxonomía, las etiquetas de interfaz y las pruebas.

## Resultados de verificación

| Ejecución | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| Fase 12 | 350 | 0 | 3 |
| Selección de privacidad, permisos, catálogo y auditoría | 73 | 0 | 0 |
| Primera ejecución completa | 360 | 3 | 3 |
| Grafos, CLI y Streamlit tras corregir la prueba | 7 | 0 | 0 |
| Fase 13 completa, 54,53 s | 363 | 0 | 3 |

Las selecciones forman parte de la suite completa. La primera ejecución falló en tres parametrizaciones de una nueva aserción del grafo. El correo del escenario CaudalSec pertenece al alcance y figura en la bitácora general. Se corrigió la prueba para que exija exactamente las seis sustituciones de IPv4 privadas del documento. El recorrido de Streamlit comprueba además que una entrada con un correo muestra el recuento correspondiente.

La ejecución final se realizó sobre una exportación aislada de la base con configuración, código y pruebas superpuestos y verificados por hash. La comparación JUnit por clase, nombre y estado confirmó los 353 resultados anteriores y 13 casos nuevos aprobados. Las tres omisiones requieren muestras externas mediante `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

Las [pruebas de privacidad](../tests/integration/test_privacy_skills.py) verifican la taxonomía, el máximo de severidad, las entradas vacías, los permisos cruzados, la retirada de artefactos obsoletos, la validación de datos guardados y la correlación de trazas. En ambos perfiles se comprobó que un nombre sintético repetido y un correo quedan fuera de las cargas de las skills, del resultado de los agentes, de la caché y del registro de auditoría del caso probado.

Con los permisos de fase 12 se compararon doce resultados de los dos agentes en los dos perfiles con entrada vacía, texto sencillo y correo sintético. Coincidieron con la base. Esa comparación no cubre el cambio deliberado en las listas de decisiones contextuales descrito anteriormente.

Para reproducir desde la raíz con el entorno de pruebas activo, ejecutar

```powershell
python -m src.skills
python -m src.observability.metrics
python -m pytest tests/integration/test_privacy_skills.py tests/integration/test_skill_catalog.py tests/unit/test_skill_registry.py tests/integration/test_observability.py tests/test_aegisdoc.py -q --tb=short
python -m pytest tests/test_workflow_smoke.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase13.xml
```

La fase 14 queda pendiente.
