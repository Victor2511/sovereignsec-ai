"""Consulta local de las capacidades y los permisos efectivos del MVP."""

import json

from .loader import SkillConfigError, describe_catalog


if __name__ == "__main__":
    try:
        print(json.dumps(describe_catalog(), ensure_ascii=False, indent=2))
    except SkillConfigError:
        raise SystemExit("Configuración inválida. Revisa skills.yaml y agents.yaml.") from None
