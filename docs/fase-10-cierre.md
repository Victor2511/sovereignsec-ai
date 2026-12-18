# Fase 10 · Cierre de la migración del MVP

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `9d9bdcfaee5eacff76471cd2d40519833008ab36`

**El MVP conserva las entradas CLI y Streamlit, los perfiles y los historiales.** La migración termina con 326 pruebas aprobadas, tres omitidas y cero fallos. El clasificador experimental y la auditoría documental siguen desactivados de forma predeterminada.

## Arquitectura de cierre

```mermaid
flowchart TD
    CLI[CLI] --> W[LangGraph · workflow]
    CLI --> D[runtime.dependencies]
    UI[Streamlit · Aegis, AI Safety y GRC] --> D
    W --> D
    D --> R[AgentRuntime · AegisDoc, ChromaStore y LLM opcional]
    W --> N[nodes · ramas paralelas]
    N --> M[reducers · consolidación]
    W --> G[GRC y Report]
    M --> G
    G --> S[Skills con permisos]
    G --> O[Observabilidad opcional]
    S --> O
    CLI --> C[Clasificador opcional]
    C --> O
    V[Vistas con historial] --> H[SessionService y SessionStore]
```

La [fábrica común](../src/runtime/dependencies.py) sustituye cuatro construcciones duplicadas. El cliente comparte la instancia de AegisDoc del runtime. Si su configuración produce ValueError se conserva el almacén y el cliente queda en None. La inicialización del catálogo sigue en el flujo que la necesita.

[workflow.py](../src/graph/workflow.py) conserva la preparación, las transiciones, los lotes y la ejecución. [nodes.py](../src/graph/nodes.py) adapta la salida de cada rama y [reducers.py](../src/graph/reducers.py) combina los resultados en el orden declarado. El perfil lite sigue siendo secuencial. En full se conserva el límite de concurrencia del perfil. Las vistas directas mantienen sus servicios.

## Revisión de dependencias y rutas

Se analizaron los nodos Import e ImportFrom de los archivos Python de src con AST, incluyendo importaciones relativas, locales y de tipos. Se contó una arista por par de módulos distintos. Se pasó de 119 módulos y 326 aristas a 122 y 328. Todas las rutas internas explícitas resolvieron a módulos del árbol. Este análisis estático no identifica consumidores externos ni importaciones construidas dinámicamente.

| Ruta o símbolo | Decisión y motivo |
|---|---|
| `src.graph.workflow.create_runtime` | Sigue exponiendo la misma función que `src.runtime.dependencies.create_runtime`. La CLI y las tres vistas ya usan la nueva ruta. |
| `_parallel_node`, `_join_nodes`, `_ParallelState` | Se trasladaron sin alias en workflow al no encontrar consumidores externos al módulo. Los dos constructores se llaman ahora `parallel_node` y `join_nodes`. |
| `src.agents._common.AgentRuntime` | Se conserva una sola clase compartida por los agentes y el adaptador documental. El contrato BaseAgent permanece en core. |
| `src.runtime.llm_client` | Se redujeron los consumidores en src de ocho a dos. La vista Red Team y su asesor aún usan el adaptador. Se preservan cliente, excepciones y nombre del logger. Para código nuevo usar `src.intelligence.llm`. |
| `src.agents.report_agent._literal` | El generador de informes de Red Team aún importa esta referencia de report_service. |
| `src.agents.blue_team_case` | La CLI y la vista DFIR siguen usando la fachada. La implementación se reparte entre los servicios del caso. |
| `data/*_sessions.json` | Se conserva la lectura histórica de los cuatro dominios. Se copia un origen válido a `data/sessions/` solo si falta el destino. Un destino dañado provoca un error. Se preserva el original. |

Se identificó el ciclo preexistente entre `dfir_native` y `upx_isolation`. La primera dirección es una importación local dentro de `tool_inventory`. Al excluir esa arista únicamente del análisis, los 122 módulos admitieron orden topológico. Se conserva la carga diferida. Si se reorganizan esas utilidades conviene separar sus dependencias compartidas y repetir las pruebas forenses.

## Evidencia de compatibilidad

| Corte | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|
| [Línea base](fase-0-linea-base.md) | 176 | 15 | 3 |
| [Estabilización](fase-0.1-estabilizacion.md) | 193 | 0 | 3 |
| [Fase 9](fase-9-observabilidad.md) | 319 | 0 | 3 |
| Cierre | 326 | 0 | 3 |

La suite completa se ejecutó en 53,66 s en una exportación aislada del commit base con los cambios de código y pruebas comprobados por hash. Se compararon los informes JUnit por clase, nombre y estado. Los 322 casos previos conservaron su resultado. Las [siete pruebas nuevas](../tests/integration/test_migration_closure.py) verifican identidad de importaciones, construcción en ambas vistas con ambos perfiles, funcionamiento sin proveedor y consolidación determinista sin mutar el estado.

La ayuda de CLI coincidió byte por byte antes y después. La suite incluye el recorrido Streamlit de Aegis, la ejecución del grafo en ambos perfiles y la migración de historiales temporales. Las omisiones requieren muestras externas mediante `DFIR_TEST_LINUX_ELF`, `DFIR_TEST_ENDPOINT_AD1` y `DFIR_TEST_VMEM`. No se certificaron proveedores externos ni hardware de producción.

Para repetir desde la raíz en un entorno de prueba con las dependencias del MVP y las opcionales de Deep Learning instaladas, ejecutar

```powershell
python -m pytest tests/integration/test_migration_closure.py tests/test_workflow_smoke.py -q
python -m pytest -q -ra --tb=short --junitxml=../phase10.xml
python -m src.main --help
```

## Mantenimiento y reversión

- Conservar los adaptadores mientras existan consumidores. Revisar referencias internas y externas y probar los imports antes de retirar una ruta.
- El [piloto sintético](fase-8-entrenamiento-documental.md) obtuvo F1 macro de 0,832 frente al objetivo de 0,85. Requiere validación independiente con documentos autorizados antes de su activación. La auditoría de fase 9 sigue siendo opcional y requiere gestionar el límite local de 5 MiB.
- Para revertir esta fase, volver a desplegar el código de `9d9bdcf` y repetir las pruebas. Esta entrega no cambia formatos de sesiones, índices, pesos ni configuración. Conservar los datos del usuario durante la reversión.
