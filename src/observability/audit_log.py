"""Auditoría local con campos cerrados y tamaño limitado."""
from collections import Counter
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Literal

import yaml
from filelock import FileLock
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.skills.catalog import AgentId, known_skill
from src.state.security_state import ProfileType

from .deep_learning import PILOTS, ModelUse

ROOT = Path(__file__).resolve().parents[2]
AUDIT = ROOT / "outputs/observability/document.jsonl"
LIMIT = 5 * 1024 * 1024
_lock = Lock()


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    timestamp_ms: int = Field(ge=0)
    trace_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    parent_span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    operation: str
    agent: AgentId | Literal["other"] | None
    profile: ProfileType | Literal["other"]
    status: Literal["ok", "error", "degraded", "denied", "disabled", "profile_disabled", "invalid_input",
                    "invalid_config", "invalid_model", "missing_model", "missing_dependency", "inference_error"]
    version: str | None = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    duration_ms: float = Field(ge=0, allow_inf_nan=False)

    dl: ModelUse | None = None

    @model_validator(mode="after")
    def check_dl(self):
        if self.dl is not None and (
            self.operation not in PILOTS or self.agent != self.operation.split(".")[0]
            or self.version is None or self.status != ("degraded" if self.dl.fallback else "ok")
        ):
            raise ValueError("Metadatos de inferencia incompatibles.")
        return self

    @field_validator("operation")
    @classmethod
    def validate_operation(cls, value: str) -> str:
        if value not in ("workflow", "agent", "classifier", "unknown_skill") and not known_skill(value):
            raise ValueError("Operación fuera del catálogo.")
        return value


MAX_BACKUPS = 10
_pending: dict[Path, Counter] = {}


class Settings(BaseModel):
    model_config = ConfigDict(strict=True)
    document_audit: bool = False
    audit_max_bytes: int | None = Field(default=None, ge=1, le=50 * 1024 * 1024)
    audit_backups: int = Field(default=3, ge=0, le=MAX_BACKUPS)


@lru_cache(maxsize=1)
def _settings(root: Path) -> Settings:
    try:
        data = yaml.safe_load((root / "config/logging.yaml").read_text(encoding="utf-8-sig"))
        return Settings.model_validate(data)
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        return Settings()


def enabled() -> bool:
    return _settings(ROOT).document_audit


enabled.cache_clear = _settings.cache_clear


def limit() -> int:
    return _settings(ROOT).audit_max_bytes or LIMIT


def backups() -> int:
    return _settings(ROOT).audit_backups


def _archive(index: int) -> Path:
    return AUDIT.with_name(f"{AUDIT.name}.{index}")


def paths():
    """Incluye archivos de una configuración anterior hasta la siguiente rotación."""
    for index in range(MAX_BACKUPS, 0, -1):
        path = _archive(index)
        if path.exists():
            yield path
    if AUDIT.exists():
        yield AUDIT


@contextmanager
def locked(*, timeout=0.5):
    with _lock:
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(str(AUDIT) + ".lock", timeout=timeout):
            yield


class Counters(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
    written: int = Field(default=0, ge=0)
    dropped: int = Field(default=0, ge=0)
    rotations: int = Field(default=0, ge=0)


def stats_path() -> Path:
    return AUDIT.with_name(AUDIT.name + ".stats.json")


def counters() -> Counters:
    try:
        return Counters.model_validate_json(stats_path().read_bytes())
    except FileNotFoundError:
        return Counters()


def _flush() -> None:
    # El fichero auxiliar solo contiene recuentos. Conservar incrementos si falla el disco.
    pending = _pending[AUDIT]
    totals = counters()
    for name, amount in pending.items():
        setattr(totals, name, getattr(totals, name) + amount)
    path = stats_path()
    temp = path.with_suffix(".tmp")
    temp.write_text(totals.model_dump_json(), encoding="utf-8")
    temp.replace(path)
    del _pending[AUDIT]


def pending_counts() -> dict:
    return dict(_pending.get(AUDIT, {}))


def _increment(name: str) -> None:
    _pending.setdefault(AUDIT, Counter())[name] += 1
    try:
        _flush()
    except (OSError, ValueError):
        pass


def record_drop() -> None:
    try:
        with locked(timeout=0):
            _increment("dropped")
    except OSError:
        with _lock:
            _pending.setdefault(AUDIT, Counter())["dropped"] += 1


def _rotate() -> None:
    keep = backups()
    for index in range(MAX_BACKUPS, keep, -1):
        _archive(index).unlink(missing_ok=True)
    if keep:
        for index in range(keep, 1, -1):
            previous = _archive(index - 1)
            if previous.is_file():
                previous.replace(_archive(index))
        AUDIT.replace(_archive(1))
    else:
        AUDIT.unlink()
    _increment("rotations")


def append(event: Event) -> None:
    data = event.model_dump_json(exclude={"dl"} if event.dl is None else None)
    line = (data + "\n").encode()
    with locked():
        if AUDIT.exists() and not AUDIT.is_file():
            raise OSError("Destino de auditoría inválido.")
        if len(line) > limit():
            AUDIT.touch(exist_ok=True)
            _increment("dropped")
            return
        if AUDIT.exists() and AUDIT.stat().st_size + len(line) > limit():
            _rotate()
        with AUDIT.open("ab") as stream:
            stream.write(line)
        _increment("written")
