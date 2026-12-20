# Fase 1 · Contratos fundamentales de core

18 de diciembre de 2026 · Rama `feat/skills-and-dl-mvp` · Base estabilizada `36d73582c01403cea1a8a19b451720080115908f`

## Alcance

Los cuatro agentes de dominio del grafo ya se adaptaban al mismo contrato después de enlazar el entorno de ejecución y la evidencia. En `src/graph/workflow.py`, el diccionario de agentes y el envoltorio paralelo usan ahora `BaseAgent` en lugar de repetir la firma. Las funciones originales siguen recibiendo sus dependencias como antes. No se modifican `AgentRuntime`, `SecurityState`, los nodos de preparación y consolidación, las transiciones ni los perfiles.

| Archivo de src/core | Responsabilidad |
|---|---|
| `__init__.py` | Expone los contratos públicos. Importar el paquete no inicia servicios ni carga Streamlit, ChromaDB o LangGraph. |
| `base_agent.py` | Protocolo estructural de un callable que recibe y devuelve un estado completo. Es una garantía de tipado estático, sin validación automática en tiempo de ejecución. |
| `base_skill.py` | Clase abstracta genérica. La llamada pública `execute` comprueba el identificador y las clases de entrada y salida. La subclase implementa `run`. |
| `contracts.py` | Modelos Pydantic de contexto, solicitud y resultado. Reutiliza el tipo de perfil del MVP. |
| `constants.py` | Convenciones para los identificadores de agentes y skills. |
| `exceptions.py` | `SkillContractError` identifica declaraciones o mensajes incompatibles con la operación. |
| `logging.py` | `skill_log_fields` selecciona exclusivamente agente, skill y perfil. No cambia el registro global. |

## Contrato de una skill

El contexto incluye `agent_id`, `skill_id` y `profile` (`lite` o `full`). Cada identificador simple comienza por una letra ASCII minúscula, admite letras minúsculas, dígitos y guion bajo, y tiene de 1 a 64 caracteres. El identificador de skill une dos componentes con un punto. El espacio de nombres puede ser compartido entre agentes.

Ejemplo local que reproduce el contrato sin registrar capacidades en el MVP:

```python
from pydantic import BaseModel
from src.core import BaseSkill, SkillContext, SkillRequest


class Document(BaseModel):
    text: str


class Count(BaseModel):
    words: int


class WordCount(BaseSkill[Document, Count]):
    def run(self, payload: Document, context: SkillContext) -> Count:
        return Count(words=len(payload.text.split()))


context = SkillContext(agent_id="report", skill_id="shared.word_count", profile="lite")
request = SkillRequest[Document](context=context, payload=Document(text="Informe mensual"))
result = WordCount("shared.word_count", Document, Count).execute(request)
assert result.context == context and result.output.words == 2
```

Los modelos externos son estrictos, rechazan campos adicionales e impiden reasignaciones. Los modelos de contenido definen su propia validación e inmutabilidad. Un mensaje mal formado produce `pydantic.ValidationError`. Una operación incompatible produce `SkillContractError`. Los errores del dominio se propagan al llamador.

Los campos de contenido se excluyen de la representación de los mensajes. La serialización conserva los datos completos. Para trazas, usar solo los campos de `skill_log_fields` y evitar registrar solicitudes, resultados o detalles completos de validación. La validación de nombres no otorga permisos.

## Verificación

| Ejecución | Recogidas | Aprobadas | Fallidas | Omitidas | Tiempo |
|---|---:|---:|---:|---:|---:|
| [Fase 0.1](fase-0.1-estabilizacion.md) | 196 | 193 | 0 | 3 | 51,59 s |
| Contratos de fase 1 | 13 | 13 | 0 | 0 | 0,05 s |
| Suite completa de fase 1 | 209 | 206 | 0 | 3 | 51,07 s |

Se compararon los informes JUnit por módulo, identificador y resultado. Los 196 casos anteriores conservan su estado. Las tres omisiones corresponden a los mismos datos externos opcionales de ELF, imagen de equipo y memoria. Se ejecutó también el ejemplo anterior y se comprobó la independencia de las importaciones de core. No se ejecutó un analizador estático de tipos.

Reproducción con Python 3.12.10 y pytest 9.2.0, desde una copia aislada sin sesiones locales ni archivo de entorno. Para la ejecución previa al commit se exportó la base con `git archive` y se superpusieron `src/core/*.py`, `src/graph/workflow.py` y `tests/unit/test_core_contracts.py`.

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest -q tests/unit/test_core_contracts.py
python -m pytest -q -ra --tb=short --junitxml=../phase1.xml
```

Usar el entorno virtual de la fase 0.1. El Python global del equipo no incluye pytest.

## Límite de la fase

No hay catálogo, carga de YAML, autorización, despacho de skills ni integración de aprendizaje profundo en esta fase. La operación de ejemplo solo existe en la documentación y las pruebas. La segunda fase deberá validar permisos antes de llamar a una skill.
