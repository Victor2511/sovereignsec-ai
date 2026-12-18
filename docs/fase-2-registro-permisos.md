# Fase 2 · Registro y permisos de skills

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base `6dd86e8584b040e515f439cf364ffb238ebf809d`

## Qué cambia

Se puede cargar un catálogo local, consultar las capacidades disponibles por agente y perfil y ejecutar una solicitud tipada mediante `SkillExecutor`. La primera operación es el ejemplo de conteo de palabras de la [fase 1](fase-1-contratos-core.md), ahora implementado en `src/skills/shared/word_count.py`. Cuenta grupos de caracteres separados por espacios en blanco, sin llamadas al LLM ni persistencia.

| Agentes | lite | full |
|---|---|---|
| GRC, Report | `shared.word_count` | `shared.word_count` |
| Aegis, AI Safety, Blue Team, Cloud Security, Red Team | Sin permisos | Sin permisos |

Esta matriz solo afecta a la nueva capa. LangGraph, las funciones actuales de los agentes, Streamlit y la CLI mantienen su funcionamiento. El agente no invoca automáticamente el conteo de palabras. Esa conexión queda para la fase 3.

## Carga y decisión de acceso

1. `load_executor()` crea un `SkillRegistry` con las implementaciones explícitas de la aplicación. El registro rechaza identificadores duplicados. El YAML no importa módulos.
2. `loader.py` lee [skills.yaml](../config/skills.yaml) y [agents.yaml](../config/agents.yaml) desde la raíz del proyecto, con independencia del directorio de trabajo. El primer archivo define disponibilidad y perfiles. El segundo define agentes habilitados y asignaciones.
3. Se comprueban tipos, claves, perfiles, agentes, duplicados, referencias al catálogo e implementaciones. Si la carga falla se produce `SkillConfigError` sin devolver un ejecutor parcial. Los archivos editados se aplican al volver a cargar. Los ejecutores existentes conservan sus permisos anteriores y deben sustituirse para aplicar revocaciones.
4. `permissions.py` conserva únicamente las ternas permitidas de agente, perfil y capacidad. Las listas vacías, los agentes ausentes y las entradas deshabilitadas no conceden acceso.
5. `executor.py` verifica primero la coincidencia del llamador con el contexto y después el permiso efectivo. Una denegación produce `SkillPermissionError` antes de resolver la implementación. La skill autorizada comprueba los tipos de entrada y salida según el contrato de fase 1.

**Límite de confianza.** El ejecutor no autentica personas ni aísla código Python. Los argumentos `agent_id` y `profile` deben proceder del nodo y el perfil de ejecución de confianza. No se deben copiar desde una solicitud externa. Llamar directamente a una implementación elude la política del ejecutor. La futura integración debe canalizar las llamadas por `SkillExecutor`.

## Ejemplo local reproducible

Desde la raíz, con el entorno virtual del MVP:

```python
from src.core import SkillContext, SkillRequest
from src.skills import load_executor
from src.skills.shared.word_count import Document

executor = load_executor()
assert executor.allowed("report", "lite") == {"shared.word_count"}
assert not executor.allowed("aegis", "lite")

context = SkillContext(agent_id="report", profile="lite", skill_id="shared.word_count")
request = SkillRequest[Document](context=context, payload=Document(text="Informe mensual"))
result = executor.execute(request, agent_id="report", profile="lite")
assert result.output.words == 2
```

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| Fase 1 | 209 | 206 | 0 | 3 | 51,07 s |
| Pruebas unitarias de core y skills | 45 | 45 | 0 | 0 | 0,37 s |
| Fase 2 completa | 241 | 238 | 0 | 3 | 50,93 s |

Se compararon los informes JUnit por módulo, identificador y resultado. Los 209 casos previos conservan su estado. Las tres omisiones siguen correspondiendo a las muestras opcionales de ELF, imagen de equipo y memoria. Los 32 casos nuevos de `tests/unit/test_skill_registry.py` cubren la configuración real, denegación previa a la resolución, identidades y perfiles incompatibles, duplicados, errores de lectura, referencias desconocidas, cambios de configuración y validación del contenido.

Se ejecutó el ejemplo anterior. Para la suite completa se utilizó una exportación limpia de la base con los nuevos archivos de configuración, código y pruebas. Se compararon sus hashes con la copia de trabajo. Para reproducir las pruebas en una copia limpia de esta fase con el entorno virtual activo:

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest -q tests/unit --tb=short
python -m pytest -q -ra --tb=short --junitxml=../phase2.xml
```

El alcance se limita al catálogo y a la ejecución explícita. No se incorporaron modelos, entrenamiento, nuevas dependencias ni llamadas automáticas de los agentes.
