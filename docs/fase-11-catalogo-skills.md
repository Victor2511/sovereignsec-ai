# Fase 11. Catálogo de skills y observabilidad

Base `21fda0e` de la rama `feat/skills-and-dl-mvp`. Se conservaron las dos skills del MVP y sus permisos. La auditoría permanece desactivada por defecto. Git ya no rastrea el historial antiguo de AI Safety en esta revisión. No se leyeron ni modificaron las sesiones del usuario.

## Consulta de permisos

Desde la raíz del proyecto y con el entorno virtual activo, ejecutar

```powershell
python -m src.skills
```

El comando devuelve el mismo informe JSON que la función Python `src.skills.describe_catalog()`. Se comprobó que la consulta funciona sin cargar LangGraph, Streamlit, ChromaDB, NumPy ni el módulo de trazas. No ejecuta operaciones de dominio.

| Campo | Cómo interpretarlo |
|---|---|
| `registered` | Implementaciones locales disponibles en el código, incluidas las que falten en el YAML. |
| `skills` | Estado de activación y perfiles configurados en [skills.yaml](../config/skills.yaml). |
| `agents` | Presencia en [agents.yaml](../config/agents.yaml), habilitación para skills, asignaciones y resultado efectivo por perfil. |
| `grant_count` | Número de combinaciones autorizadas de agente, perfil y skill. |

| Agente | lite | full |
|---|---|---|
| GRC | shared.summarize y shared.word_count | shared.summarize y shared.word_count |
| Report | shared.summarize y shared.word_count | shared.summarize y shared.word_count |
| Aegis, AI Safety, Blue Team, Cloud Sec y Red Team | Ninguna | Ninguna |

Las cuatro asignaciones producen ocho permisos efectivos. Los cinco agentes restantes conservan su lógica de dominio. La consulta relee la configuración de disco. Los runtimes ya iniciados conservan el ejecutor que cargaron al primer uso. Recrear el runtime tras cambiar permisos.

## Registro, permisos y auditoría

[El catálogo](../src/skills/catalog.py) define las identidades de los siete agentes y la lista explícita de clases locales. Cada implementación declara su ID. La construcción del registro comprueba que coincida con el identificador de la instancia y rechaza duplicados. El [cargador](../src/skills/loader.py) valida los dos YAML para la consulta y para la ejecución. Una configuración inválida interrumpe la carga. Los YAML no importan código.

El [ejecutor](../src/skills/executor.py) exige que agente y perfil coincidan con el contexto y comprueba permisos antes de resolver la implementación. La [auditoría](../src/observability/audit_log.py) usa las mismas identidades de confianza. Conserva el agente llamador y el nombre de una skill conocida incluso ante una denegación. Sustituye agentes ajenos al catálogo por `other` y nombres de skills desconocidos por `unknown_skill`. El lector de métricas descarta líneas con identificadores no admitidos y las cuenta en `invalid_lines`.

Se conservan los eventos de la fase 9 y las operaciones especiales de agente y clasificador. Si en el futuro se retira una clase del código, sus eventos históricos dejarán de pasar la validación actual. Conviene preservar o migrar esas identidades antes de retirarlas. Deshabilitar una skill en YAML conserva su identidad histórica.

## Incorporar una skill en una fase posterior

1. Crear una clase local de BaseSkill con modelos de entrada y salida, un ID estable de la forma `grupo.nombre` y un constructor sin argumentos ni efectos externos.
2. Añadir la clase a `IMPLEMENTATIONS`. Configurar los perfiles y asignar solo los agentes necesarios en los YAML.
3. Integrar la llamada explícita desde el agente mediante el ejecutor, con datos saneados y una salida compatible cuando falten permisos. La asignación por sí sola no genera llamadas.
4. Revisar `python -m src.skills` y probar autorización, denegación y privacidad en ambos perfiles. Con la auditoría activa en un entorno de prueba, verificar `python -m src.observability.metrics`.

La [prueba de extensión](../tests/integration/test_skill_catalog.py) registra temporalmente `example.count` y asigna Aegis solo en lite. Las métricas recogen éxito en lite y denegación en full. Esta clase existe únicamente en las pruebas y no amplía el catálogo del MVP.

## Verificación del MVP

| Ejecución | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| Fase 10 | 326 | 0 | 3 |
| Catálogo, integración documental y observabilidad | 63 | 0 | 0 |
| Fase 11 completa | 338 | 0 | 3 |

La suite específica tardó 2,10 s. La completa tardó 54,15 s en una copia aislada de la base con el código y las pruebas superpuestos y verificados por hash. Se compararon los informes JUnit por clase, nombre y estado. Los 329 casos de fase 10 conservaron su resultado y se añadieron 12 casos aprobados. Los 63 casos específicos forman parte del total.

Las tres omisiones requieren muestras externas mediante `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. La CLI del clasificador devolvió `disabled` en full y `profile_disabled` en lite. La consulta de métricas confirmó que la captura está apagada. No se cambiaron dependencias, perfiles, pesos ni permisos del MVP.

Para repetir las comprobaciones en un entorno de prueba, ejecutar

```powershell
python -m pytest tests/integration/test_skill_catalog.py tests/integration/test_observability.py tests/unit/test_skill_registry.py tests/integration/test_document_skills.py -q --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase11.xml
python -m src.skills
python -m src.observability.metrics
python -m src.main classify-document --profile full
python -m src.main classify-document --profile lite
```
