"""Asistencia táctica ofensiva/defensiva basada en servicios y evidencias observadas."""

from dataclasses import dataclass
import re

from src.red_team.correlation import Fact


@dataclass(frozen=True)
class TacticalSuggestion:
    fact_id: str
    asset: str
    service_summary: str
    hypotheses: tuple[str, ...]
    suggested_commands: tuple[str, ...]
    kill_chain_phases: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    verification_note: str


_RULES: tuple[tuple[re.Pattern[str], dict[str, tuple[str, ...]]], ...] = (
    (
        re.compile(r"\b(?:vsftpd\s*2\.3\.4|ftp)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: acceso anónimo FTP, credenciales débiles o versiones de FTP con vulnerabilidades conocidas (p. ej. revisar versión exacta y avisos/CVEs correspondientes en el laboratorio).",
            ),
            "commands": (
                "nmap -sV --script=ftp-anon,ftp-syst,ftp-vuln-* -p <PUERTO> <HOST>",
                "nc -nv <HOST> <PUERTO>",
            ),
            "kill_chain": ("Reconnaissance", "Weaponization / Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:proftpd)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: versión específica de ProFTPD con módulos o vulnerabilidades conocidas (p. ej. revisar versión y CVEs aplicables al build), además de login anónimo o credenciales débiles.",
            ),
            "commands": (
                "nmap -sV --script=ftp-anon,ftp-syst,ftp-vuln-* -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:openssh|ssh)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: exposición de servicio SSH, versiones antiguas, algoritmos/cifrados débiles o autenticación por contraseña habilitada.",
            ),
            "commands": (
                "nmap -sV --script=ssh2-enum-algos,ssh-auth-methods -p <PUERTO> <HOST>",
                "ssh -o PreferredAuthentications=keyboard-interactive,password <USUARIO>@<HOST> -p <PUERTO>",
            ),
            "kill_chain": ("Reconnaissance", "Lateral Movement / Access (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1021.004 · Remote Services: SSH"),
        },
    ),
    (
        re.compile(r"\b(?:samba|smbd|netbios|microsoft-ds|smb)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: recursos compartidos SMB legibles/escribibles, sesiones nulas, firma SMB deshabilitada o vulnerabilidades conocidas en ramas heredadas de Samba/SMB.",
            ),
            "commands": (
                "nmap -sV --script=smb-enum-shares,smb-enum-users,smb-security-mode,smb-vuln-* -p 139,445 <HOST>",
                "smbclient -L //<HOST>/ -N",
                "nxc smb <HOST> --shares",
            ),
            "kill_chain": ("Reconnaissance", "Lateral Movement (por validar)"),
            "mitre": ("T1135 · Network Share Discovery", "T1021.002 · Remote Services: SMB/Windows Admin Shares"),
        },
    ),
    (
        re.compile(r"\b(?:apache|httpd|nginx|php|tomcat|http)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: aplicaciones web, rutas/directorios expuestos, parámetros susceptibles a inyección/LFI/RFI/deserialización o versiones del servidor/framework con CVEs aplicables.",
            ),
            "commands": (
                "nmap -sV --script=http-title,http-methods,http-robots.txt,http-enum -p <PUERTO> <HOST>",
                "gobuster dir -u http://<HOST>:<PUERTO>/ -w /usr/share/wordlists/dirb/common.txt",
                "katana -u http://<HOST>:<PUERTO> -d 2",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation (por validar)"),
            "mitre": ("T1595 · Active Scanning", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:mysql|mariadb|postgresql|postgres|mssql)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: motor de base de datos expuesto en red, credenciales débiles/por defecto, configuración de red permisiva o CVEs asociados a la versión detectada.",
            ),
            "commands": (
                "nmap -sV --script=mysql-info,mysql-empty-password,ms-sql-info,pgsql-info -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Collection / Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1213 · Data from Information Repositories"),
        },
    ),
    (
        re.compile(r"\b(?:distcc|distccd)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: demonio distcc expuesto sin autenticación; en versiones heredadas (p. ej. GNU distcc 3.x / Ubuntu 4.2.4 en labs) revisar CVE-2004-2687 y ejecución remota de comandos.",
            ),
            "commands": (
                "nmap -sV --script=distcc-cve2004-2687 -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:unrealircd)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: servicio UnrealIRCd expuesto (p. ej. versiones antiguas como 3.2.8.1 en entornos de laboratorio, históricamente vinculadas a CVE-2010-2075) o configuración insegura.",
            ),
            "commands": (
                "nmap -sV --script=irc-info,irc-unrealircd-backdoor -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:x11|6000)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: servidor X11 accesible desde la red sin autenticación estricta (p. ej. permisos abiertos de acceso), lo que permitiría captura de pantalla o interacción si no está restringido.",
            ),
            "commands": (
                "nmap -sV --script=x11-access -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Collection / Lateral Movement (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1113 · Screen Capture (por validar)"),
        },
    ),
    (
        re.compile(r"\b(?:bindshello|root shell|ingres|shell|rlogin|rexec)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: listener de shell o servicio remoto sin autenticación o con autenticación débil/por defecto expuesto directamente en el puerto.",
            ),
            "commands": (
                "nmap -sV -sC -p <PUERTO> <HOST>",
                "nc -nv <HOST> <PUERTO>",
            ),
            "kill_chain": ("Reconnaissance", "Initial Access / Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1021 · Remote Services"),
        },
    ),
    (
        re.compile(r"\b(?:java-rmi|rmiregistry|ajp13|tomcat)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: exposición de Java RMI / JMX o conector AJP (p. ej. revisar si aplica CVE-2020-1938 según versión/configuración) o interfaces administrativas con credenciales débiles.",
            ),
            "commands": (
                "nmap -sV --script=rmi-dumpregistry,ajp-auth,ajp-headers,http-enum -p <PUERTO> <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1190 · Exploit Public-Facing Application"),
        },
    ),
    (
        re.compile(r"\b(?:irc|vnc|rdp|telnet|rpcbind|nfs|status|nlockmgr)\b", re.I),
        {
            "hypotheses": (
                "Hipótesis a verificar: servicio de red, RPC/NFS o administración remota expuesto con controles débiles, recursos compartidos/exportaciones permisivos o CVEs asociados a la versión.",
            ),
            "commands": (
                "nmap -sV --script=nfs-showmount,rpcinfo,vnc-info -p <PUERTO> <HOST>",
                "showmount -e <HOST>",
            ),
            "kill_chain": ("Reconnaissance", "Exploitation / Lateral Movement (por validar)"),
            "mitre": ("T1046 · Network Service Discovery", "T1210 · Exploitation of Remote Services"),
        },
    ),
)


def suggest_for_fact(fact: Fact) -> TacticalSuggestion | None:
    """Genera sugerencias tácticas a partir de un servicio o hallazgo observado."""
    if not fact.service:
        return None
    svc = fact.service
    if svc.state not in {"open", "open|filtered"}:
        return None

    blob = " ".join(part for part in (svc.name, svc.version_info, fact.excerpt) if part)
    service_summary = f"{svc.transport}/{svc.port} ({svc.name or 'unknown'} {svc.version_info or ''})".strip()

    hypotheses: list[str] = []
    commands: list[str] = []
    kill_chain: list[str] = []
    mitre: list[str] = []

    for pattern, data in _RULES:
        if pattern.search(blob):
            hypotheses.extend(data["hypotheses"])
            commands.extend(
                cmd.replace("<HOST>", fact.host).replace("<PUERTO>", str(svc.port))
                for cmd in data["commands"]
            )
            kill_chain.extend(data["kill_chain"])
            mitre.extend(data["mitre"])

    if not hypotheses:
        hypotheses.append(
            f"Hipótesis a verificar para {service_summary}: revisar banner, protocolo y posibles CVEs o configuraciones débiles asociadas a la versión detectada."
        )
        commands.append(f"nmap -sV -sC -p {svc.port} {fact.host}")
        kill_chain.append("Reconnaissance")
        mitre.append("T1046 · Network Service Discovery")

    return TacticalSuggestion(
        fact_id=fact.id,
        asset=fact.asset,
        service_summary=service_summary,
        hypotheses=tuple(dict.fromkeys(hypotheses)),
        suggested_commands=tuple(dict.fromkeys(commands)),
        kill_chain_phases=tuple(dict.fromkeys(kill_chain)),
        mitre_techniques=tuple(dict.fromkeys(mitre)),
        verification_note=(
            "Sugerencias derivadas de evidencia observada; requieren comprobación manual en el laboratorio "
            "antes de considerar una vulnerabilidad confirmada."
        ),
    )


def build_tactical_plan(facts: list[Fact]) -> list[TacticalSuggestion]:
    """Construye sugerencias ordenadas por prioridad del hallazgo."""
    ordered = sorted(facts, key=lambda f: (-f.score, f.host, f.id))
    suggestions: list[TacticalSuggestion] = []
    for fact in ordered:
        item = suggest_for_fact(fact)
        if item is not None:
            suggestions.append(item)
    return suggestions