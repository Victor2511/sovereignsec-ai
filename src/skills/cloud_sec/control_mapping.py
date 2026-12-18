"""Correspondencias internas con referencias del catálogo local de controles."""

from typing import Literal

from pydantic import BaseModel, ConfigDict

from src.core import BaseSkill, SkillContext

# Referencias propuestas para revisión. No implican conformidad.
_ACCESS = "ISO/IEC 27001:2022 A.5.15"
_IDENTITY = "NIST CSF 2.0 PR.AA-01"
_CONFIG = "OWASP Top 10:2025 A02:2025"
CONTROL_MAP = {
    "iac-privileged": (_ACCESS, _CONFIG),
    "iac-root": (_ACCESS, _IDENTITY),
    "iac-user-unspecified": (_IDENTITY,),
    "iac-open-ingress": (_ACCESS, _CONFIG),
    "iac-host-network": (_CONFIG,),
    "iac-inline-secret": (_IDENTITY,),
}


class CloudReferences(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    rules: tuple[Literal[
        "iac-privileged", "iac-root", "iac-user-unspecified", "iac-open-ingress",
        "iac-host-network", "iac-inline-secret", "unknown",
    ], ...]


class ControlLinks(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    total: int
    mappings: tuple[tuple[int, tuple[str, ...]], ...]
    unmapped: tuple[int, ...]


class ControlMapping(BaseSkill[CloudReferences, ControlLinks]):
    ID = "cloud_sec.control_mapping"

    def __init__(self):
        super().__init__(self.ID, CloudReferences, ControlLinks)

    def run(self, payload: CloudReferences, context: SkillContext) -> ControlLinks:
        mappings, unmapped = [], []
        for index, rule in enumerate(payload.rules, 1):
            controls = CONTROL_MAP.get(rule)
            if controls:
                mappings.append((index, controls))
            else:
                unmapped.append(index)
        return ControlLinks(total=len(payload.rules), mappings=tuple(mappings), unmapped=tuple(unmapped))
