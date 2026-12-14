"""Inventario mínimo para la auditoría de evidencias."""
from hashlib import sha256
from threading import Lock

from src.red_team.executor.wsl_executor import kali_check, local_digest
from src.red_team.scope import ScopePolicy

_INSTALL_LOCK = Lock()


def check_kali_tools(distro="kali-linux", *, policy: ScopePolicy | None = None, install_jq=False):
    if install_jq and not (policy and policy.auto_install and policy.profile == "audit"):
        raise ValueError("Instalar jq requiere perfil audit y auto_install habilitado.")
    local = local_digest(b"")
    result = {"local_sha256": local.exit_code == 0 and local.stdout == sha256(b"").hexdigest(),
              "distro": distro, "receipts": [local], "kali_sha256": False, "jq": False, "installed": []}

    def probe(name):
        receipt = kali_check(distro, name, policy=policy)
        result["receipts"].append(receipt)
        return receipt

    try:
        digest = probe("sha256")
    except ValueError as exc:
        result["diagnostic"] = str(exc)
        return result
    result["kali_sha256"] = digest.exit_code == 0 and digest.stdout == sha256(b"").hexdigest() + "  -"
    if not result["kali_sha256"]:
        return result
    with _INSTALL_LOCK:
        jq = probe("jq")
        if install_jq and jq.exit_code == 127:
            if probe("update").exit_code == 0 and probe("install-jq").exit_code == 0:
                jq = probe("jq")
                if jq.exit_code == 0 and jq.stdout.startswith("jq-"):
                    result["installed"].append("jq · APT · repositorios configurados en " + distro)
        result["jq"] = jq.exit_code == 0 and jq.stdout.startswith("jq-")
    return result
