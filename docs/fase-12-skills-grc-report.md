# Fase 12. Cobertura documental y validación de referencias

Base `778aef4` de la rama `feat/skills-and-dl-mvp`. El MVP incorpora dos comprobaciones locales y deterministas. Los avisos permiten continuar con la generación del informe. Se mantienen los contratos del estado, la CLI, las vistas y las dos skills compartidas.

## Catálogo y permisos

| Agente | Skill propia | Perfiles | Clave JSON en artifacts |
|---|---|---|---|
| GRC | [grc.evidence_coverage](../src/skills/grc/evidence_coverage.py) | lite y full | `grc_evidence_coverage` |
| Report | [report.validate_references](../src/skills/report/validate_references.py) | lite y full | `report_reference_validation` |

Cada agente mantiene además `shared.summarize` y `shared.word_count`. El catálogo pasa de dos a cuatro implementaciones y de ocho a doce permisos efectivos. Los otros cinco agentes mantienen sus asignaciones vacías. Se verificó la denegación cruzada en ambos perfiles.

El [adaptador documental](../src/agents/_document_skills.py) usa los hallazgos saneados que recibió cada agente. Pasa solo los campos necesarios al ejecutor, que aplica las comprobaciones de identidad y permisos. Cada agente limpia su resultado anterior antes de comprobar si puede recalcularlo. La auditoría opcional de fase 11 reconoce ambas operaciones sin cambios adicionales. No se añadieron llamadas a modelos ni dependencias.

## GRC y la evidencia vinculada

La unidad de cálculo es cada etiqueta distinta en `frameworks`. Puede representar un marco completo o un control específico. Se normalizan los espacios y se ignoran las diferencias de mayúsculas. Se conserva la primera grafía para mostrarla. Las referencias recuperadas por RAG como contexto y la regla automática de seguimiento de GRC quedan fuera del cálculo.

El agente convierte `evidence_sanitized` en un indicador de texto no vacío tras recortar espacios. La skill recibe el indicador y las referencias saneadas. Una referencia queda cubierta si al menos uno de los hallazgos vinculados contiene texto de evidencia. La presencia de texto por sí sola no acredita suficiencia, autenticidad ni cumplimiento normativo.

Por ejemplo, si el primer hallazgo cita C1 y C2 sin evidencia y el segundo aporta evidencia para C1, el resultado es

```json
{"total":2,"covered":1,"missing":["C2"],"unmapped":[]}
```

`unmapped` contiene las posiciones de los hallazgos sin referencias utilizables. Si falta toda referencia, el total es cero. El informe independiente de GRC muestra **Cobertura documental** cuando hay referencias o hallazgos sin vincular. En LangGraph, GRC conserva el JSON con `generate_report=False` y Report lo mantiene en el estado. El Markdown final del grafo muestra los avisos propios de Report.

## Report y la integridad de las referencias

Report comprueba el ID y la lista de marcos de cada hallazgo de entrada. Utiliza la copia saneada anterior a la consolidación por ID de su runtime. El control detecta repeticiones que llegan a Report, pero no puede reconstruir duplicados eliminados en etapas anteriores.

- `missing_ids` recoge identificadores vacíos tras recortar espacios. `duplicate_ids` señala las apariciones posteriores de un ID repetido, distinguiendo mayúsculas.
- `missing_references` señala listas vacías o con alguna entrada en blanco. `duplicate_references` detecta repeticiones dentro del mismo hallazgo al normalizar espacios y mayúsculas. Compartir una referencia entre hallazgos es válido.
- Los índices empiezan en uno y siguen el orden de entrada de cada comprobación. La numeración del anexo puede diferir porque se ordena por severidad. El informe muestra recuentos por tipo de incidencia en **Referencias por revisar** solo si hay observaciones.

Ejemplo con dos hallazgos que comparten ID, el primero con una referencia duplicada y el segundo sin referencias

```json
{"total":2,"missing_ids":[],"duplicate_ids":[2],"missing_references":[2],"duplicate_references":[1]}
```

El análisis es estructural. No consulta normas externas, comprueba enlaces web ni verifica que un código exista en una edición concreta. Ambos resultados se guardan como cadenas JSON para conservar el contrato de `SecurityState.artifacts`. En Python se pueden leer mediante `json.loads(state["artifacts"]["grc_evidence_coverage"])` cuando la clave esté presente.

## Pruebas y compatibilidad

| Ejecución | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| Fase 11 | 338 | 0 | 3 |
| Selección específica de fase 12 | 75 | 0 | 0 |
| Suite completa de fase 12 | 350 | 0 | 3 |

La selección tardó 2,50 s y forma parte de la suite completa de 56,22 s. Se ejecutó la suite completa sobre una exportación aislada de la base con código, configuración y pruebas superpuestos y comprobados por hash. Los 341 identificadores de la fase 11 conservaron su estado según JUnit. Se actualizaron las expectativas del catálogo, los permisos, las cargas y las trazas para reconocer las nuevas operaciones. Se añadieron doce casos aprobados.

Las [pruebas unitarias](../tests/unit/test_specialized_skills.py) y [de integración](../tests/integration/test_document_skills.py) cubren duplicados, posiciones, entradas vacías, saneamiento, cobertura compartida, permisos y retirada de resultados anteriores. Las tres omisiones requieren las muestras externas indicadas por `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

Con el catálogo YAML de fase 11 se compararon los artefactos completos de GRC y Report antes y después del cambio. Los ocho resultados coincidieron para ambos perfiles y dos entradas sintéticas, una vacía y otra con una referencia repetida sin evidencia.

```powershell
python -m src.skills
python -m pytest tests/unit/test_specialized_skills.py tests/integration/test_skill_catalog.py tests/integration/test_observability.py tests/unit/test_skill_registry.py tests/integration/test_document_skills.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase12.xml
```

Para desactivar una comprobación, cambiar su campo `enabled` a `false` en [skills.yaml](../config/skills.yaml) o retirar su asignación en [agents.yaml](../config/agents.yaml). Recrear el runtime y regenerar el informe. Los documentos ya guardados conservan su contenido. La fase 13 queda pendiente.
