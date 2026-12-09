"""Correlación pasiva de transferencias. Solo conserva metadatos y huellas."""

import re
import struct
from collections import defaultdict, deque
from hashlib import sha256


def describe_bytes(data: bytes) -> str:
    preview = data[:65536].lower()
    if data.startswith(b"MZ"):
        description = "cabecera MZ"
    elif b"<%@ page" in preview or b"<script runat=" in preview:
        description = "directiva o bloque de servidor compatible con ASP.NET"
    elif re.match(rb"\s*(?:<!doctype html|<html|<head|<body)", preview):
        description = "HTML"
    else:
        description = "datos sin firma reconocida"
    return f"{len(data)} bytes capturados · {description} · SHA-256 {sha256(data).hexdigest()}"


def _smb_messages(payload):
    length = int.from_bytes(payload[1:4], "big")
    if len(payload) < 4 + length or payload[0] != 0:
        return
    message = payload[4:4 + length]
    while len(message) >= 64 and message[:4] == b"\xfeSMB":
        nxt = struct.unpack_from("<I", message, 20)[0]
        if nxt and (nxt < 64 or nxt > len(message) or nxt % 8):
            return
        yield message[:nxt or len(message)]
        if not nxt:
            return
        message = message[nxt:]


class Transfers:
    def __init__(self):
        self._create = {}
        self._handles = {}
        self._pending = {}
        self._http = defaultdict(deque)

    def smb(self, payload, connection, reference, timestamp, evidence):
        for message in _smb_messages(payload):
            command, flags = struct.unpack_from("<H2xI", message, 12)
            message_id = struct.unpack_from("<Q", message, 24)[0]
            session = struct.unpack_from("<Q", message, 40)[0]
            request = (connection, session, message_id)
            scope = (connection, session)
            response = flags & 1
            status = struct.unpack_from("<I", message, 8)[0]
            if command == 5 and not response and len(message) >= 120:
                offset, length = struct.unpack_from("<HH", message, 108)
                if offset >= 120 and 0 < length <= 1024 and offset + length <= len(message) and length % 2 == 0:
                    name = message[offset:offset + length].decode("utf-16-le", "replace")
                    self._create[request] = name
            elif command == 5 and response:
                name = self._create.pop(request, None)
                if name is not None and status == 0 and len(message) >= 144:
                    self._handles[scope, message[128:144]] = name
            elif command == 6 and not response and len(message) >= 88:
                self._handles.pop((scope, message[72:88]), None)
            elif command in (8, 9) and not response and len(message) >= 112:
                name = self._handles.get((scope, message[80:96]))
                if name is None:
                    continue
                offset, length, position = struct.unpack_from("<HIQ", message, 66)
                if command == 9:
                    if offset < 112 or offset + length > len(message) or not length:
                        continue
                    description = describe_bytes(message[offset:offset + length])
                    evidence.add("smb_write", name, f"{reference}, SMB2 WRITE offset {position}: {description}",
                                 timestamp=timestamp)
                self._pending[request] = name, position, reference, length, command
            elif command in (8, 9) and response:
                pending = self._pending.pop(request, None)
                if pending is None:
                    continue
                name, position, previous, length, original = pending
                if original != command or status != 0 or len(message) < 80:
                    continue
                count = struct.unpack_from("<I", message, 68)[0]
                if not 0 < count <= length:
                    continue
                if command == 9:
                    evidence.add("smb_ack", name,
                                 f"{previous} → {reference}, SMB2 WRITE confirmado por el servidor: {count} bytes en offset {position}",
                                 timestamp=timestamp)
                else:
                    offset = message[66]
                    if offset >= 80 and offset + count <= len(message):
                        description = describe_bytes(message[offset:offset + count])
                        evidence.add("smb_read", name, f"{previous} → {reference}, SMB2 READ offset {position}: {description}",
                                     timestamp=timestamp)

    def http(self, payload, flow, reference, timestamp, evidence):
        header, _, body = payload.partition(b"\r\n\r\n")
        start = header.split(b"\r\n", 1)[0]
        if match := re.fullmatch(rb"([A-Z]+) (/[^ \r\n]*) HTTP/1\.[01]", start):
            method = match[1].decode("ascii")
            target = match[2].split(b"?", 1)[0].split(b"#", 1)[0].decode("ascii", "replace")
            waiting = self._http[flow]
            if len(waiting) < 64:
                waiting.append((target, reference, method))
            if body:
                evidence.add("http_request_body", target, f"{reference}, HTTP {method}: {describe_bytes(body)}",
                             timestamp=timestamp)
            return
        status = re.match(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)", start)
        if not status or status[1].startswith(b"1"):
            return
        s, d, sport, dport = flow
        waiting = self._http.get((d, s, dport, sport))
        if not waiting:
            return
        target, request_ref, method = waiting.popleft()
        media = re.search(rb"(?im)^content-type:[ \t]*([a-z0-9.+/-]+)", header)
        media_text = f", Content-Type {media[1].decode('ascii')}" if media else ""
        detail = describe_bytes(body) if body and method != "HEAD" else "sin cuerpo visible"
        evidence.add("http_exchange", target,
                     f"{request_ref} → {reference}, HTTP {method} / {status[1].decode('ascii')}{media_text}: {detail}",
                     timestamp=timestamp)
