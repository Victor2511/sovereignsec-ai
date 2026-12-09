"""Inspección estática y acotada de artefactos HTTP sin persistir sus bytes."""

import base64
import binascii
import re
import struct
from datetime import datetime, timezone
from hashlib import sha256

MAX_INSPECT_BYTES = 4 * 1024 * 1024
_ENCODED = re.compile(rb"(?<![A-Za-z0-9+/=])={0,2}[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_ESCAPED_HEX = re.compile(rb"(?:\\x[0-9A-Fa-f]{2}){8,}")
_QUOTED = re.compile(rb"""(["'])([^"'\r\n]*)\1""")
_JOIN = re.compile(rb"[\x20\t\r\n]*(?:\+|&)[\x20\t\r\n]*")
_FOLLOW_LENGTH = re.compile(rb"(?m)^[ \t]*[0-9]{3,10}[ \t]*\r?$")
_DELIMITED_PE = re.compile(
    rb"(?i)(?<![0-9a-f])4\s*d[_:;,\s]+5\s*a(?:[_:;,\s]+[0-9a-f]\s*[0-9a-f](?![0-9a-f])){30,}"
)
_PS_ASSIGN = re.compile(rb"^\$([a-zA-Z_]\w*)\s*=(?!=)\s*(.*)$")
_PS_TERM = re.compile(rb"""\s*(?:\$([a-zA-Z_]\w*)|(["'])([^"'\r\n]*)\2)""")
_PS_REMOVE = re.compile(rb"""(?i)\s*-replace\s+(["'])([#_!@%~,/:=-])\1\s*,\s*(["'])\3""")
_LOLBIN = re.compile(
    r"""(?i)(?:[a-z]:[\\/][^"'\r\n<>]{0,240}?[\\/])?\b(?:mshta|wscript|cscript|regsvr32|"""
    r"""rundll32|powershell|cmd|certutil|bitsadmin|msiexec|installutil|msbuild|regasm|regsvcs)\.exe\b"""
)
_WRITE = re.compile(
    r"""(?i)\b(?:SaveToFile|CreateTextFile|WriteAllBytes|WriteAllText|WriteAllLines)\b[ \t(]*"""
    r"""(["'])([^"'\r\n]{1,260})\1"""
)


def _pe(data: bytes, start: int):
    """Valida límites COFF, cabecera opcional y rangos de las secciones en disco."""
    if len(data) - start < 64:
        return None
    header = start + struct.unpack_from("<I", data, start + 60)[0]
    if header < start + 64 or header + 24 > len(data) or data[header:header + 4] != b"PE\0\0":
        return None
    count, stamp = struct.unpack_from("<HI", data, header + 6)
    size = struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    table = optional + size
    if not 1 <= count <= 96 or size < 96 or table + count * 40 > len(data):
        return None
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in {0x10B, 0x20B} or (magic == 0x20B and size < 112):
        return None
    extent = struct.unpack_from("<I", data, optional + 60)[0]
    if not table + count * 40 - start <= extent <= len(data) - start:
        return None
    for section in range(table, table + count * 40, 40):
        raw_size, offset = struct.unpack_from("<II", data, section + 16)
        if raw_size:
            if offset < table + count * 40 - start or offset + raw_size > len(data) - start:
                return None
            extent = max(extent, offset + raw_size)
    directory = 96 if magic == 0x10B else 112
    if size >= directory + 40 and struct.unpack_from("<I", data, optional + directory - 4)[0] > 4:
        offset, length = struct.unpack_from("<II", data, optional + directory + 32)
        if length:
            if offset < extent or offset + length > len(data) - start:
                return None
            extent = offset + length
    return extent, stamp


def _decode_literal(token, origin):
    if len(token) < 24 or not _ENCODED.fullmatch(token):
        return
    if len(token) % 2 == 0 and re.fullmatch(rb"[0-9A-Fa-f]+", token):
        decoded = binascii.unhexlify(token)
        yield decoded, f"{origin}, hexadecimal"
        if decoded.endswith(b"ZM"):
            yield decoded[::-1], f"{origin}, hexadecimal invertido por pares"
        if token[-4:].lower() == b"a5d4":
            yield binascii.unhexlify(token[::-1]), f"{origin}, hexadecimal invertido por caracteres"
        return
    for label, encoded in (("Base64", token), ("Base64 invertido por caracteres", token[::-1])):
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except binascii.Error:
            continue
        if label == "Base64" or decoded.startswith(b"MZ"):
            yield decoded, f"{origin}, {label}"
        if label == "Base64" and decoded.endswith(b"ZM"):
            yield decoded[::-1], f"{origin}, bytes Base64 invertidos"


def _script_literals(data):
    """Lee constantes y cadenas explícitas de constantes unidas por + o &."""
    cursor = 0
    for _ in range(256):
        first = _QUOTED.search(data, cursor)
        if first is None:
            return
        cursor = first.end()
        parts = [first[2]]
        for _ in range(255):
            join = _JOIN.match(data, cursor)
            part = _QUOTED.match(data, join.end()) if join else None
            if part is None:
                break
            parts.append(part[2])
            cursor = part.end()
        label = "concatenación de literales" if len(parts) > 1 else "literal entre comillas"
        yield b"".join(parts), f"{label} en offset {first.start():#x}", first.start(), cursor, len(parts) > 1


def _constant_path(expression, variables):
    expression = expression.strip()
    if expression.startswith(b"(") and expression.endswith(b")"):
        expression = expression[1:-1].strip()
    cursor, parts = 0, []
    for _ in range(32):
        match = _PS_TERM.match(expression, cursor)
        if not match:
            return None
        variable, quote, literal = match.groups()
        if variable:
            part = variables.get(variable.lower())
            if part is None:
                return None
        elif quote == b'"' and (b"$" in literal or b"`" in literal):
            return None
        else:
            part = literal
        cursor = match.end()
        parts.append(part)
        if remove := _PS_REMOVE.match(expression, cursor):
            if expression[remove.end():].strip():
                return None
            value = b"".join(parts).replace(remove[2], b"")
            return value if len(value) <= 4096 else None
        rest = expression[cursor:].lstrip()
        if not rest:
            value = b"".join(parts)
            return value if len(value) <= 4096 else None
        if not rest.startswith(b"+"):
            return None
        cursor = len(expression) - len(rest) + 1
    return None


def _powershell_paths(data):
    variables = {}
    for index, line in enumerate(data.splitlines(), 1):
        if index > 4096:
            break
        line = line.strip()
        if len(line) > 8192 or not line.startswith((b"$", b"'", b'"', b"(")):
            continue
        assignment = _PS_ASSIGN.fullmatch(line)
        value = _constant_path(assignment[2] if assignment else line, variables)
        if assignment:
            name = assignment[1].lower()
            if value is None:
                variables.pop(name, None)
            elif len(variables) < 128 or name in variables:
                variables[name] = value
        if value and _LOLBIN.search(value.decode("latin-1")):
            yield value, f"concatenación o -replace literal de PowerShell en línea {index}"


def _candidates(data):
    yield data, "cuerpo HTTP"
    normalized = _FOLLOW_LENGTH.sub(lambda match: b" " * len(match[0]), data)
    for index, match in enumerate(_DELIMITED_PE.finditer(normalized)):
        if index >= 16:
            break
        candidate = binascii.unhexlify(re.sub(rb"[_:;,\s]", b"", match[0]))
        if _pe(candidate, 0):
            yield candidate, f"hexadecimal delimitado en offset {match.start():#x}"
    yield from _powershell_paths(data)
    encoded_joins = []
    for literal, origin, start, end, joined in _script_literals(data):
        if not literal:
            continue
        if joined and _ENCODED.fullmatch(literal):
            encoded_joins.append((start, end))
            yield from _decode_literal(literal, origin)
        if len(literal) <= 4096:
            if joined:
                yield literal, origin
            reversed_literal = literal[::-1]
            if _LOLBIN.search(reversed_literal.decode("latin-1")):
                yield reversed_literal, f"{origin}, invertido por caracteres"
    for index, match in enumerate(_ENCODED.finditer(data)):
        if index >= 64:
            break
        if not any(start <= match.start() and match.end() <= end for start, end in encoded_joins):
            yield from _decode_literal(match[0], f"literal en offset {match.start():#x}")
    for index, match in enumerate(_ESCAPED_HEX.finditer(data)):
        if index >= 16:
            break
        yield binascii.unhexlify(match[0].replace(b"\\x", b"")), f"literal hex escapado en offset {match.start():#x}"


def inspect_http_payload(data: bytes, target: str, reference: str, timestamp, evidence) -> None:
    if not data or len(data) > MAX_INSPECT_BYTES:
        return
    for candidate, provenance in _candidates(data):
        scope = f"{reference} · {provenance}"
        for index, match in enumerate(re.finditer(rb"MZ", candidate)):
            if index >= 64:
                break
            start = match.start()
            if not (parsed := _pe(candidate, start)):
                continue
            extent, stamp = parsed
            binary = candidate[start:start + extent] if start else candidate
            ref = f"{scope} · PE offset {start:#x} · {len(binary)} bytes"
            if start:
                ref += " (rango delimitado por cabeceras)"
            digest = sha256(binary).hexdigest()
            evidence.add("http_pe_sha256", digest, f"{target} · {ref}", timestamp=timestamp)
            if stamp not in {0, 0xFFFFFFFF}:
                utc = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                evidence.add("http_pe_timestamp", utc, f"{target} · {ref} · PE FileHeader.TimeDateStamp · SHA-256 {digest}",
                             timestamp=timestamp)
        text = candidate.decode("latin-1")
        if b"\x00" in candidate[:160]:
            text += "\n" + candidate.decode("utf-16-le", errors="replace")
        for index, match in enumerate(_LOLBIN.finditer(text)):
            if index >= 16:
                break
            value = match[0].replace("\\\\", "\\")
            evidence.add("http_lolbin", value, f"{target} · {scope} · literal de script", timestamp=timestamp)
        for index, match in enumerate(_WRITE.finditer(text)):
            if index >= 16:
                break
            value = match[2].replace("\\\\", "\\")
            if re.fullmatch(r"(?:[A-Za-z]:)?[\w .\\/-]{1,248}\.[A-Za-z0-9]{1,12}", value):
                evidence.add("http_drop_candidate", value, f"{target} · {scope} · argumento literal de escritura",
                             certainty="inferred", timestamp=timestamp)
