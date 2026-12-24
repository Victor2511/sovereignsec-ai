from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .validators import ScopePolicy, is_host_in_scope


@dataclass(frozen=True)
class ScopeEngagement:
    name: str
    policy: ScopePolicy
    authorized: bool = False
    notes: str = ""

    def allows_target(self, target: str) -> tuple[bool, str | None]:
        if not self.authorized:
            return False, "engagement_not_authorized"
        if not is_host_in_scope(target, self.policy):
            return False, "target_out_of_scope"
        return True, None


def load_scope_file(path: str | Path) -> ScopeEngagement:
    """Carga un manifiesto de alcance desde JSON (o YAML si PyYAML está disponible)."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")

    if file_path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("PyYAML no está instalado; usa JSON o instala pyyaml.") from exc
        data: dict[str, Any] = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text)

    blocked = data.get("blocked_commands") or [
        "rm -rf",
        "mkfs",
        "dd if=",
        ":(){",
        "shutdown",
        "reboot",
        "mimikatz",
    ]

    policy = ScopePolicy.from_strings(
        cidrs=data.get("allowed_cidrs") or [],
        domains=data.get("allowed_domains") or [],
        ports=data.get("allowed_ports") or [],
        require_explicit_scope=bool(data.get("require_explicit_scope", True)),
        blocked_commands=blocked,
    )

    return ScopeEngagement(
        name=str(data.get("name", file_path.stem)),
        policy=policy,
        authorized=bool(data.get("authorized", False)),
        notes=str(data.get("notes", "")),
    )
