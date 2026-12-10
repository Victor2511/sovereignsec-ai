"""Lectura acotada de contenedores de evidencia, sin extracción a disco."""

import stat
import zlib
from email import policy
from email.parser import BytesParser
from hashlib import sha256
from io import BytesIO
from pathlib import PureWindowsPath
from zipfile import BadZipFile, ZipFile

try:
    from pyzipper import AESZipFile
    from pyzipper.zipfile import BadZipFile as AESBadZipFile
except ImportError:
    AESZipFile = None
    AESBadZipFile = BadZipFile

_MAX_MEMBERS = 32
_MAX_EXPANDED = 25 * 1024 * 1024


def inspect_sample_container(data, filename, evidence, *, zip_password=None, inspect_member):
    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or filename.casefold().endswith(".zip")
    if not is_zip and not filename.casefold().endswith(".eml"):
        return False
    count, total = 0, 0
    archive_type = AESZipFile or ZipFile

    def visit(blob, name, ref, depth):
        nonlocal count, total
        if depth > 3:
            evidence.limitations.append("Se alcanzó el límite de anidamiento de contenedores.")
            return

        def member(label, child):
            nonlocal count, total
            if count >= _MAX_MEMBERS or total + len(child) > _MAX_EXPANDED:
                evidence.limitations.append("Se alcanzó el límite de archivos o bytes expandidos.")
                return
            count += 1
            total += len(child)
            digest = sha256(child).hexdigest()
            child_ref = f"Miembro SHA-256 {digest} · {ref} → {label} · {len(child)} bytes"
            evidence.add("sample_member_sha256", digest, child_ref)
            evidence.add("sample_member", label, child_ref)
            visit(child, label, child_ref, depth + 1)

        if blob.startswith((b"PK\x03\x04", b"PK\x05\x06")) or name.casefold().endswith(".zip"):
            try:
                with archive_type(BytesIO(blob)) as archive:
                    for item in archive.infolist()[:_MAX_MEMBERS]:
                        label = PureWindowsPath(item.filename).name
                        if item.is_dir() or stat.S_ISLNK(item.external_attr >> 16):
                            continue
                        evidence.add("archive_entry", label, f"{ref} · directorio ZIP, {item.file_size} bytes")
                        if item.flag_bits & 1 and not zip_password:
                            evidence.limitations.append("ZIP cifrado. Aporta la contraseña o el archivo interno para inspeccionar su contenido.")
                            continue
                        if item.compress_type == 99 and AESZipFile is None:
                            evidence.limitations.append("El ZIP requiere soporte AES de pyzipper. Instala las dependencias del proyecto o aporta el archivo interno.")
                            continue
                        if item.file_size > _MAX_EXPANDED - total or count >= _MAX_MEMBERS:
                            evidence.limitations.append("Se alcanzó el límite de archivos o bytes expandidos.")
                            continue
                        try:
                            with archive.open(item, pwd=zip_password) as stream:
                                child = stream.read(_MAX_EXPANDED - total + 1)
                            member(label, child)
                        except (RuntimeError, NotImplementedError, BadZipFile, AESBadZipFile, ValueError, EOFError, zlib.error):
                            evidence.limitations.append("No se pudo leer un miembro ZIP. Comprueba la contraseña, el cifrado y la integridad.")
                    if len(archive.infolist()) > _MAX_MEMBERS:
                        evidence.limitations.append("El inventario ZIP se limitó a 32 entradas.")
            except (OSError, BadZipFile, AESBadZipFile, ValueError, EOFError):
                evidence.limitations.append("El contenedor ZIP no se pudo interpretar.")
        elif name.casefold().endswith(".eml"):
            try:
                message = BytesParser(policy=policy.default).parsebytes(blob)
                for header, kind in (("From", "mail_sender"), ("Reply-To", "mail_reply_to"),
                                     ("Return-Path", "mail_return_path"), ("Subject", "mail_subject")):
                    value = message.get(header)
                    if value:
                        evidence.add(kind, str(value), f"{ref} · cabecera {header} declarada")
                        if header == "From":
                            for address in getattr(value, "addresses", ())[:8]:
                                if address.domain:
                                    evidence.add("mail_sender_domain", address.domain, f"{ref} · dominio de From declarado")
                                    evidence.add("mail_sender_address", address.addr_spec, f"{ref} · dirección de From declarada")
                for index, part in enumerate(message.walk()):
                    if index >= 128:
                        evidence.limitations.append("Se alcanzó el límite de partes MIME inspeccionadas.")
                        break
                    if part.is_multipart():
                        continue
                    if label := part.get_filename():
                        member(PureWindowsPath(label).name, part.get_payload(decode=True) or b"")
            except (ValueError, RecursionError, UnicodeError):
                evidence.limitations.append("El EML contiene una estructura MIME o cabecera ilegible.")
        elif blob:
            inspect_member(blob, ref)

    visit(data, filename, filename, 0)
    return True
