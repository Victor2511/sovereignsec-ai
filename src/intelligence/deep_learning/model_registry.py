"""Configuración y carga local de un clasificador documental versionado."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from zipfile import BadZipFile
from zlib import error as ZlibError

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.runtime.profile_manager import PROJECT_ROOT, RuntimeProfile

if TYPE_CHECKING:
    from .architectures.document_classifier import DocumentMLP


class _DocumentConfig(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    enabled: bool
    architecture: Literal["document_mlp_v1"]
    version: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class _Registry(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    document_classifier: _DocumentConfig


@dataclass(frozen=True)
class LoadedModel:
    status: Literal[
        "profile_disabled", "disabled", "invalid_config", "missing_model",
        "invalid_model", "missing_dependency", "ready",
    ]
    version: str | None = None
    model: "DocumentMLP | None" = None


def load_document_model(profile: RuntimeProfile, root: Path = PROJECT_ROOT) -> LoadedModel:
    if profile.name != "full" or not profile.enable_deep_classifiers:
        return LoadedModel("profile_disabled")
    try:
        raw = (root / "config/models.yaml").read_text(encoding="utf-8-sig")
        config = _Registry.model_validate(yaml.safe_load(raw)).document_classifier
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError):
        return LoadedModel("invalid_config")
    if not config.enabled:
        return LoadedModel("disabled")
    if not config.version or not config.sha256:
        return LoadedModel("invalid_config")

    path = root / "models/exported" / f"document-{config.version}.npz"
    limit = 512 * 1024
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except FileNotFoundError:
        return LoadedModel("missing_model", config.version)
    except OSError:
        return LoadedModel("invalid_model", config.version)
    if len(data) > limit or sha256(data).hexdigest() != config.sha256:
        return LoadedModel("invalid_model", config.version)
    try:
        from .architectures.document_classifier import DocumentMLP
    except (ImportError, OSError):
        return LoadedModel("missing_dependency", config.version)
    try:
        model = DocumentMLP(data)
    except (BadZipFile, ZlibError, EOFError, OSError, ValueError, RuntimeError, OverflowError):
        return LoadedModel("invalid_model", config.version)
    return LoadedModel("ready", config.version, model)
