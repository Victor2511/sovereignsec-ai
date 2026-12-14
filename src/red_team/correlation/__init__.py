"""Consolidación determinista de evidencia. El modelo solo puede cambiar la prioridad."""
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit

from src.red_team.executor.wsl_executor import Receipt
from src.red_team.remediation import REVIEWS
from src.red_team.scope import ScopePolicy
from src.red_team.tools import Record
from src.red_team.tools.inventory import Service, declared_cves


@dataclass(frozen=True)
class Source:
    format: str
    target: str
    sha256: str
    size: int
    checks: tuple[Receipt, ...]


@dataclass(frozen=True)
class Features:
    kind: str
    status: str
    sources: int
    baseline: int


Scorer = Callable[[Features], int]


@dataclass(frozen=True)
class Fact:
    id: str
    host: str
    asset: str
    kind: str
    excerpt: str
    status: str
    score: int
    references: tuple[str, ...]
    remediation: str
    frameworks: tuple[str, ...]
    closure: str = ""
    guidance_url: str = ""
    service: Service | None = None
    cves: tuple[str, ...] = ()
    confidence: str = "observed"


_A02 = ("OWASP A02:2025 · configuración de seguridad",)
_GUIDE = {
    "surface-cors": (60, "Revisar los orígenes permitidos y la necesidad de acceso entre orígenes.", _A02),
    "surface-headers": (35, "Contrastar las cabeceras ausentes con la política del sitio y del proxy.", _A02),
    "signing": (15, "Contrastar la política efectiva de firma SMB con la configuración aprobada.", ()),
    "share_type": (10, "Revisar propietarios y permisos efectivos de los recursos compartidos.", ()),
    "ad": (10, "Cotejar las cantidades con el inventario autorizado del dominio.", ()),
    "http": (10, "Contrastar la ruta con el catálogo de servicios publicado.", ()),
    "service": (10, "Verificar propietario y necesidad del servicio. Revisar telemetría de descubrimiento.", ()),
    "auth_error": (35, "Contrastar el rechazo con los eventos de inicio de sesión y la política efectiva de acceso.", ()),
    "cve_reference": (40, "Verificar el inventario de paquetes y el aviso del proveedor antes de decidir si aplica.", ()),
    "alert": (45, "Solicitar evidencia independiente y revisar los controles afectados.", ()),
}


def correlate(policy: ScopePolicy, imports: list[tuple[Source, list[Record]]],
              scorer: Scorer | None = None) -> list[Fact]:
    groups = defaultdict(dict)
    for source, rows in imports:
        for row in rows:
            if row.service and source.format != "nmap":
                raise ValueError("El origen del inventario no coincide.")
            key = (policy.require(row.asset), row.kind, row.excerpt, row.service)
            groups[key][f"{source.format} · {source.sha256} · {row.locator}"] = source.sha256
    facts = []
    for (asset, kind, excerpt, service), refs in groups.items():
        closure = guidance_url = ""
        status = "Observado"
        confidence = "observed"
        if kind == "alert":
            status, confidence = "Inferido", "inferred"
        if kind.startswith("reported-"):
            review = REVIEWS[kind.removeprefix("reported-")]
            baseline, advice, frameworks = review.priority, review.action, ()
            closure = review.closure
            status = "Declarado · pendiente de verificación"
            confidence = "reported"
            if review.reference:
                guidance_url = f"https://cheatsheetseries.owasp.org/cheatsheets/{review.reference}_Cheat_Sheet.html"
        else:
            baseline, advice, frameworks = _GUIDE[kind]
        if kind == "signing" and excerpt.endswith("=false"):
            baseline = 50
        if kind == "alert" and excerpt.startswith(("sqlmap ", "xsstrike ")):
            frameworks = ("OWASP A05:2025 · hipótesis de inyección",)
        if kind == "surface-cors" and policy.profile == "audit":
            status = "Validado en la captura"
            confidence = "validated"
        if service:
            frameworks = ("MITRE ATT&CK · Discovery · T1046 Network Service Discovery",
                          "Cyber Kill Chain · Reconnaissance (contexto posible)")
            closure = "Cotejar con el inventario aprobado y el registro de cambios. El escaneo puede estar autorizado."
        if kind == "ad" and excerpt.startswith("users · ") and not excerpt.startswith("users · 0 "):
            frameworks = ("MITRE ATT&CK · Discovery · T1087.002 Account Discovery: Domain Account",)
            closure = "Verificar que la recolección de cuentas figure en el registro de auditorías autorizadas."
        if kind == "auth_error":
            closure = "Cotejar origen y hora en el registro de acceso. Un rechazo aislado no demuestra un ataque."
        cves = declared_cves(excerpt) if confidence == "reported" or kind in {"alert", "cve_reference"} else ()
        if cves:
            closure = "Documentar la versión instalada, las correcciones aplicadas y el aviso del proveedor. La mención de una CVE no confirma exposición."
        features = Features(kind, status, len(set(refs.values())), baseline)
        score = scorer(features) if scorer is not None else baseline
        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("Prioridad inválida. Se esperaba un entero de 0 a 100.")
        key = sha256("\0".join((asset, kind, excerpt)).encode()).hexdigest()[:20]
        host = urlsplit(asset).hostname if "://" in asset else asset
        facts.append(Fact("audit-" + key, host, asset, kind, excerpt, status, score,
                          tuple(sorted(refs)), advice, frameworks, closure, guidance_url, service, cves, confidence))
    return sorted(facts, key=lambda fact: (-fact.score, fact.host, fact.id))
