"""Auditoría local con campos cerrados y tamaño limitado."""
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.skills.catalog import AgentId, known_skill
from src.state.security_state import ProfileType

ROOT = Path(__file__).resolve().parents[2]
AUDIT = ROOT / "outputs/observability/document.jsonl"
LIMIT = 5 * 1024 * 1024
_lock = Lock()


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    timestamp_ms: int = Field(ge=0)
    trace_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    operation: str
    agent: AgentId | Literal["other"] | None
    profile: ProfileType | Literal["other"]
    status: Literal["ok", "error", "degraded", "denied", "disabled", "profile_disabled", "invalid_input",
                    "invalid_config", "invalid_model", "missing_model", "missing_dependency", "inference_error"]
    version: str | None = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    duration_ms: float = Field(ge=0, allow_inf_nan=False)

    @field_validator("operation")
    @classmethod
    def validate_operation(cls, value: str) -> str:
        if value not in ("agent", "classifier", "unknown_skill") and not known_skill(value):
            raise ValueError("Operación fuera del catálogo.")
        return value


@lru_cache(maxsize=1)
def enabled():
    try:
        config = yaml.safe_load((ROOT / "config/logging.yaml").read_text(encoding="utf-8-sig"))
        return isinstance(config, dict) and config.get("document_audit") is True
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError):
        return False


def append(event: Event):
    line = (event.model_dump_json() + "\n").encode()
    with _lock:
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT.open("ab") as stream:
            if stream.tell() + len(line) > LIMIT:
                raise OSError("Registro lleno")
            stream.write(line)
