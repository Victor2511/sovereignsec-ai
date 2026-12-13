"""Offline examination of selected endpoint artifacts in logical AD1v4 images."""
import base64
import binascii
from contextlib import closing
import hashlib
from io import BytesIO
import ipaddress
import re
import sqlite3

from src.tools.dfir_evidence import CaseEvidence, Observation
from src.tools.memory_forensics import resolve_local_path
from src.tools.pcap_ingestor import ForensicInputError

LABELS = {
    "endpoint_md5": "MD5 del ejecutable descargado",
    "endpoint_url": "URL registrada para la descarga",
    "endpoint_app": "Aplicación que registró la descarga",
    "endpoint_mail_ip": "IP mencionada en un mensaje sobre servidores en riesgo",
    "endpoint_password": "Contraseña literal del script recuperado",
    "endpoint_secret": "Cadena del documento descifrado",
    "endpoint_document": "SHA-256 del documento descifrado",
}
INTENTS = [
    ("endpoint_md5", r"\bmd5\b"),
    ("endpoint_url", r"\burl\b.*(?:download|descarg)|(?:download|descarg).*url"),
    ("endpoint_app", r"(?:aplicacion|programa|navegador|application|browser).*?(?:download|descarg)"),
    ("endpoint_mail_ip", r"(?:mail|correo|servidores|servers).*?\bips?\b|\bips?\b.*?(?:mail|correo|servidores|servers)"),
    ("endpoint_password", r"password|contrasena"),
    ("endpoint_secret", r"secret string|cadena secreta|\bflag\b"),
]


def _members(root):
    pending = [("", root)]
    seen = 0
    while pending:
        parent, directory = pending.pop()
        for entry in directory.iterdir():
            seen += 1
            if seen > 100000:
                raise ForensicInputError("Se superó el límite de entradas de la imagen AD1.")
            path = f"{parent}/{entry.name}"
            if entry.is_dir():
                pending.append((path, entry))
            elif entry.is_file() and entry.size:
                yield path, entry


def _downloads(data):
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(data)
        db.execute("pragma trusted_schema=off")
        db.execute("pragma query_only=on")
        tables = {name: kind for name, kind, sql in db.execute("select name,type,sql from sqlite_master")
                  if sql and sql.upper().startswith("CREATE TABLE ")}
        if any(tables.get(t) != "table" for t in ("downloads", "downloads_url_chains")):
            return []
        db.set_progress_handler(lambda: 1, 2000000)
        return db.execute("""select d.id,d.target_path,c.chain_index,c.url
            from downloads d join downloads_url_chains c on c.id=d.id
            where lower(d.target_path) like '%.exe' order by d.id,c.chain_index limit 5000""").fetchall()


def _scripts(data):
    for marker in re.finditer(rb"(?i)frombase64string", data):
        start = max(0, marker.start() - 262144)
        region = data[start:marker.start()]
        for literal in re.finditer(rb"""["']([a-zA-Z0-9+/=]{80,})["']""", region):
            value = literal[1]
            for candidate in (value, value[::-1]):
                try:
                    decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
                except (ValueError, UnicodeError, binascii.Error):
                    continue
                if "rfc2898derivebytes" in decoded.lower():
                    yield start + literal.start(1), decoded


def _recipe(script):
    """Recognize the literal parameters of the .NET PBKDF2 / AES-CBC pattern."""
    def literal(key, pattern):
        match = re.search(r"(?im)^\s*\$" + key + r"\s*=\s*" + pattern, script)
        return match[1] if match else None

    password = literal("password", r"""["']([^"'\r\n]{1,128})["']""")
    salt = literal("salt", r"\[byte\[\]\]\(([\s\da-fx,]+)\)")
    iterations = literal("iterations", r"(\d{1,7})\b")
    keysize = literal("keysize", r"(16|24|32)\b")
    ivsize = literal("ivsize", r"(16)\b")
    compact = re.sub(r"\s+", "", script.lower())
    required = ("rfc2898derivebytes($password,$salt,$iterations)", "$key=$derivebytes.getbytes($keysize)",
                "$iv=$derivebytes.getbytes($ivsize)", "cryptography.aes]::create()", "::cbc", "::pkcs7")
    if not all((password, salt, iterations, keysize, ivsize)) or not all(t in compact for t in required):
        return None
    try:
        salt_bytes = bytes(int(t.strip(), 0) for t in salt.split(","))
    except ValueError:
        return None
    if not 1 <= int(iterations) <= 1000000:
        return None
    material = hashlib.pbkdf2_hmac("sha1", password.encode(), salt_bytes, int(iterations), int(keysize) + 16)
    return password, material[:-16], material[-16:]


def _inspect(root, add, notes):
    from Cryptodome.Cipher import AES
    from Cryptodome.Util.Padding import unpad
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    files = dict(_members(root))
    index = {path.lower().split("/users/", 1)[1]: (path, entry) for path, entry in files.items()
             if "/users/" in path.lower() and path.lower().endswith(".exe")}
    recipes = []
    budget = 512 * 1024**2

    def read(entry, limit):
        nonlocal budget
        if entry.size > min(limit, budget):
            if "Se omitieron miembros por límites de lectura." not in notes:
                notes.append("Se omitieron miembros por límites de lectura.")
            return b""
        budget -= entry.size
        return entry.open().read(entry.size)

    analyzed = set()
    for path, entry in files.items():
        lower = path.lower()
        if lower.endswith("/history"):
            try:
                rows = _downloads(read(entry, 64 * 1024**2))
            except sqlite3.Error:
                notes.append(f"Historial SQLite ilegible: {path}")
                continue
            app = next((app for marker, app in (("/microsoft/edge/", "Microsoft Edge"),
                       ("/google/chrome/", "Google Chrome")) if marker in lower), "Perfil Chromium")
            for row, target, chain, url in rows:
                key = str(target).replace("\\", "/").lower().partition("/users/")[2]
                if key not in index:
                    continue
                exe, member = index[key]
                ref = f"{path} · downloads.id {row}, chain_index {chain} · {target}"
                add("endpoint_url", str(url), ref)
                add("endpoint_app", app, ref)
                if exe in analyzed:
                    continue
                analyzed.add(exe)
                data = read(member, 96 * 1024**2)
                if not data.startswith(b"MZ"):
                    continue
                add("endpoint_md5", hashlib.md5(data).hexdigest(), exe)
                for offset, script in _scripts(data):
                    recipe = _recipe(script)
                    if recipe:
                        origin = f"{exe} · literal Base64 en offset {offset:#x}"
                        add("endpoint_password", recipe[0], origin)
                        recipes.append((recipe, origin))
        elif lower.endswith("hxstore.hxd") or "/unistore/" in lower:
            raw = read(entry, 32 * 1024**2)
            reported = set()
            for match in re.finditer(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", raw):
                context = raw[max(0, match.start()-150):match.end()+150].lower()
                if not re.search(rb"at risk|breach|compromis", context):
                    continue
                try:
                    ip = str(ipaddress.IPv4Address(match[0].decode()))
                except ValueError:
                    continue
                if ip in reported:
                    continue
                reported.add(ip)
                add("endpoint_mail_ip", ip, f"{path} · offset {match.start():#x}")
    for path, entry in files.items():
        if not path.lower().endswith(".enc") or not recipes:
            continue
        data = read(entry, 8 * 1024**2)
        for (_, key, iv), origin in recipes:
            try:
                plain = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
                if not plain.startswith(b"%PDF-"):
                    continue
                pdf = PdfReader(BytesIO(plain))
                digest = hashlib.sha256(plain).hexdigest()
                ref = f"{path} · AES-CBC · {origin}"
                add("endpoint_document", digest, ref)
                for page in range(min(len(pdf.pages), 32)):
                    content = pdf.pages[page].extract_text() or ""
                    for marker in re.finditer(r"(?i)(?:flag|secret(?: string)?)\s*[-:=]\s*(\S{1,256})", content):
                        add("endpoint_secret", marker[1], f"{ref} · PDF {digest[:12]} · página {page+1}")
            except (ValueError, PdfReadError):
                continue


def analyze_endpoint_image(path, root=None):
    from dissect.evidence.ad1 import AD1

    path = resolve_local_path(path)
    if (root and not path.is_relative_to(root)) or path.suffix.lower() != ".ad1" or not path.is_file():
        raise ForensicInputError("Selecciona una imagen .ad1 dentro de la carpeta permitida.")
    facts, notes = [], []
    def add(kind, value, ref):
        fact = Observation(kind, value, ref)
        if fact not in facts:
            facts.append(fact)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        try:
            _inspect(AD1(stream).root, add, notes)
        except ForensicInputError:
            raise
        except Exception as exc:
            notes.append(f"Lectura AD1 incompleta ({type(exc).__name__}). Comprueba formato, cifrado y segmentos.")
    if not facts:
        notes.append("Sin artefactos compatibles en los miembros inspeccionados.")
    return CaseEvidence("sample", path.name, digest, path.stat().st_size, tuple(facts), tuple(notes), disk_backed=True)
