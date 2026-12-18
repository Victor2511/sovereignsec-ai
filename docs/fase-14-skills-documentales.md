# Fase 14. Skills documentales de Blue Team, Cloud Sec y Red Team

Base `35014e0` en la rama `feat/skills-and-dl-mvp`. Los siete agentes disponen de al menos una skill. El catálogo pasa de seis a nueve implementaciones y de dieciséis a veintidós permisos efectivos entre los perfiles lite y full.

## Resultados disponibles

| Agente | Skill propia | Clave en state["artifacts"] |
|---|---|---|
| Blue Team | [blue_team.evidence_timeline](../src/skills/blue_team/evidence_timeline.py) | `blue_team_evidence_timeline` |
| Cloud Sec | [cloud_sec.control_mapping](../src/skills/cloud_sec/control_mapping.py) | `cloud_sec_control_mapping` |
| Red Team | [red_team.report_validation](../src/skills/red_team/report_validation.py) | `red_team_report_validation` |

Cada resultado se guarda como una cadena JSON. Las posiciones empiezan en uno y se refieren a los registros o hallazgos de entrada de cada agente, antes de la ordenación del informe. Los consumidores Python pueden recuperar los datos desde el estado devuelto por el agente o el grafo.

```python
import json

for key in ("blue_team_evidence_timeline", "cloud_sec_control_mapping", "red_team_report_validation"):
    if key in state["artifacts"]:
        result = json.loads(state["artifacts"][key])
        print(key, result["total"])
```

Las nuevas operaciones producen metadatos. Las firmas públicas, los informes Markdown, las vistas de Streamlit y las funciones independientes de casos y exportaciones conservan su comportamiento. Las vistas que omiten el agente no generan estos artefactos. No se añadieron llamadas a proveedores, entrenamiento ni dependencias.

## Blue Team

El [adaptador documental](../src/agents/_domain_documents.py) extrae fechas de los registros de la llamada actual. Acepta objetos y listas JSON, JSON por línea, CSV con cabeceras de fecha, registros tabulados con cabecera `#fields` y líneas de texto con fecha ISO al principio. En registros estructurados busca el primer campo existente entre `@timestamp`, `timestamp`, `datetime`, `date`, `time` y `ts`. Los valores numéricos se interpretan como segundos Unix. También admite segundos Unix escritos con diez dígitos y fracción opcional.

La skill recibe fechas o estados de lectura. Ordena en UTC y conserva el orden de entrada ante empates. Separa las posiciones sin fecha, las fechas inválidas y las que carecen de zona horaria. No inventa horas ni zonas. En texto libre sin un prefijo reconocido, la fecha figura como ausente. No se envían identificadores de personas, direcciones de red ni cuerpos de registros a la skill.

Para limitar el tamaño del artefacto se toman los primeros 1.000 registros antes de ordenar. `total` cuenta los registros considerados. Si hay más, `truncated` es verdadero. El límite afecta al resumen y deja intacto el análisis previo del MVP. Los documentos JSON completos se decodifican antes de limitar las filas.

Ejemplo con dos fechas y un registro sin fecha

```json
{"total":3,"ordered":[[2,"2026-06-01T11:59:00Z"],[1,"2026-06-01T12:00:00Z"]],"missing":[3],"invalid":[],"no_timezone":[],"truncated":false}
```

## Cloud Sec

El adaptador proyecta los identificadores de regla de los hallazgos ya emitidos. La tabla interna enlaza las seis reglas conocidas con referencias disponibles en el [catálogo local](../src/memory/chroma_store.py). Las asociaciones propuestas requieren revisión documental y no acreditan cumplimiento. Se mantiene intacto el campo `frameworks` original.

| Código de entrada | Referencias sugeridas por la tabla local |
|---|---|
| iac-privileged, iac-open-ingress | ISO/IEC 27001:2022 A.5.15 y OWASP Top 10:2025 A02:2025 |
| iac-root | ISO/IEC 27001:2022 A.5.15 y NIST CSF 2.0 PR.AA-01 |
| iac-user-unspecified, iac-inline-secret | NIST CSF 2.0 PR.AA-01 |
| iac-host-network | OWASP Top 10:2025 A02:2025 |

`mappings` contiene pares de posición y referencias. Para códigos desconocidos se conserva únicamente la posición en `unmapped`. Si no hay hallazgos, revisar también `state["errors"]` para distinguir un documento no interpretable de una ejecución sin resultados.

## Red Team

La comprobación se limita a la integridad documental de las filas recibidas. Cada fila se transforma en tres booleanos. Una referencia exige un ID y al menos una entrada no vacía en `frameworks`. La evidencia exige texto en `evidence_sanitized`. Para el responsable se comprueba la presencia de un campo opcional `owner` con texto. La skill nunca recibe el valor.

El contrato actual de Finding no exige ni genera un responsable. Cuando falta, `missing_owner` incluye la posición correspondiente. El agente autor no se considera responsable humano. Se preservan también `missing_reference` y `missing_evidence`. Una fila puede aparecer en varias listas. `complete` cuenta filas con los tres campos presentes. La revisión no comprueba la identidad del responsable ni la validez de la evidencia.

## Permisos, auditoría y reversión

Las tres skills están activadas en [skills.yaml](../config/skills.yaml) para lite y full, cada una asignada solo a su agente en [agents.yaml](../config/agents.yaml). El adaptador limpia el artefacto previo y consulta permisos antes de preparar los datos. El ejecutor vuelve a validar contexto y permisos. Las trazas opcionales correlacionan la llamada y su skill. La auditoría sigue apagada por defecto.

Para desactivar una operación, retirar su asignación o cambiar `enabled` a `false`, recrear el runtime y volver a ejecutar el agente. Los informes guardados no se modifican.

## Verificación

| Ejecución | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| Fase 13 | 363 | 0 | 3 |
| Selección de catálogo, permisos, auditoría y documentos | 69 | 0 | 0 |
| Primera ejecución completa | 377 | 1 | 3 |
| Prueba corregida y nuevas comprobaciones | 16 | 0 | 0 |
| Fase 14 completa, 55,06 s | 378 | 0 | 3 |

La primera ejecución detectó que la prueba de privacidad del runtime simulado devolvía un Mock sin la colección de artefactos. Se proporcionó un estado de salida con artefactos y errores, se usó el ejecutor real y se mantuvieron las comprobaciones previas. Se añadió una aserción para excluir el marcador privado del nuevo resultado.

La ejecución final usó una exportación aislada del commit base con código, configuración y pruebas superpuestos y verificados por hash. Los informes JUnit confirman que los 366 casos previos conservaron su resultado. Los [15 casos nuevos](../tests/integration/test_domain_documents.py) cubren fechas, formatos, límites, referencias sin correspondencia, campos ausentes, datos mínimos, trazas, retirada de permisos y denegaciones cruzadas. Las selecciones parciales están incluidas en el total. Las omisiones requieren muestras externas mediante `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`.

Con la configuración de permisos de fase 13 se compararon los estados devueltos antes y después por los tres agentes en ambos perfiles, con entradas vacías y sintéticas. Cloud Sec y Red Team recibieron hallazgos simulados. Las doce comparaciones coincidieron. La suite incluye pruebas de CLI, Streamlit y ejecución secuencial y paralela del grafo.

Para reproducir desde la raíz del proyecto en un entorno de prueba, ejecutar

```powershell
python -m src.skills
python -m src.observability.metrics
python -m pytest tests/integration/test_domain_documents.py tests/integration/test_skill_catalog.py tests/unit/test_skill_registry.py tests/integration/test_observability.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase14.xml
```

La fase 15 queda pendiente. El clasificador documental conserva su configuración anterior.
