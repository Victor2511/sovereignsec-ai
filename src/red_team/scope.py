"""Alcance explícito para informes offline. Nunca resuelve DNS."""
import ipaddress
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing import Literal


def host(value: str) -> str:
    value = value.lower().removesuffix(".")
    if "%" in value:
        raise ValueError("Identificador de red inválido.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if (len(value) > 253 or re.fullmatch(r"[0-9.]+", value)
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                       for part in value.split("."))):
            raise ValueError("Nombre de activo inválido.") from None
        return value


def asset(value: str) -> str:
    if "://" not in value:
        return host(value)
    if any(c.isspace() or not c.isprintable() for c in value) or any(c in value for c in "\\?#%@"):
        raise ValueError("La URL de alcance debe ser literal, sin credenciales, parámetros ni fragmentos.")
    url = urlsplit(value)
    if (url.scheme not in ("http", "https") or not url.hostname or url.netloc.endswith(":")
            or not re.fullmatch(r"(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]+)?", url.netloc)
            or url.port == 0 or any(p in {".", ".."} for p in url.path.split("/"))):
        raise ValueError("URL de alcance inválida.")
    name = host(url.hostname)
    if ":" in name:
        name = f"[{name}]"
    default = 443 if url.scheme == "https" else 80
    port = f":{url.port}" if url.port and url.port != default else ""
    return f"{url.scheme}://{name}{port}{url.path or '/'}"


class ScopePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    profile: Literal["recon", "audit"]
    assets: tuple[str, ...] = Field(min_length=1, max_length=256)
    auto_install: bool = False

    @field_validator("assets")
    @classmethod
    def normalize(cls, values):
        return tuple(str(ipaddress.ip_network(v)) if "/" in v and "://" not in v else asset(v) for v in values)

    def require(self, target: str) -> str:
        canonical = asset(target)
        if canonical in self.assets:
            return canonical
        name = urlsplit(canonical).hostname if "://" in canonical else canonical
        if name in self.assets:
            return canonical
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            address = None
        if address and any(address in ipaddress.ip_network(v) for v in self.assets if "/" in v and "://" not in v):
            return canonical
        raise ValueError("Se rechazó un activo fuera del alcance.")
