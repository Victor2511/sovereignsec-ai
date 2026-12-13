import hashlib
from io import BytesIO
import os
from pathlib import Path
import struct

import pytest
from Cryptodome.Cipher import AES

from src.agents.blue_team_case import answer_case, render_case_report
from src.tools.elf_forensics import _decode_literal
from src.tools.sample_forensics import analyze_sample


def test_other_elf_rebased_entry_and_missing_table():
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x201234, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x200000, 0, 120, 120, 4096)
    item = analyze_sample(ident + header + load, "example.bin")
    case = (item,)
    assert "0x501234" in answer_case(case, "entry point if the image base is 0x500000?").text
    assert "sin tabla" in " ".join(item.limitations)
    assert "Sin coincidencias" in answer_case(case, "What are the C2 domains?").text
    assert not any(f.kind == "elf_decoder" for f in item.observations)


def test_truncated_elf_keeps_hash():
    blob = b"\x7fELF\x02"
    item = analyze_sample(blob, "bad.bin")
    assert item.sha256 == hashlib.sha256(blob).hexdigest()
    assert any("ELF parcial" in note for note in item.limitations)


def test_data_only_literal_recovery():
    class KeyImage:
        stream = BytesIO(b"test-key")

        def address_offsets(self, address, size):
            if address == 0x9000 and size == 8:
                yield 0

    value = b"unrelated.example.net"
    used = len(value) + 8
    shift = used % 8 or 4
    rotated = bytes(((c >> shift) | (c << (8 - shift))) & 255 for c in value)
    ciphertext = AES.new(b"test-key".ljust(32, b"\0"), AES.MODE_CBC, bytes(16)).encrypt(
        (bytes(8) + rotated).ljust(32, b"\0"))
    stack = dict(enumerate(ciphertext, 32))
    args = {"esi": 32, "edx": used, "r8d": 8, "ecx": 0x9000}
    assert _decode_literal(KeyImage(), args, stack) == value.decode()
    del stack[35]
    assert _decode_literal(KeyImage(), args, stack) is None


def test_real_linux_sample_when_supplied():
    if not (path := os.getenv("DFIR_TEST_LINUX_ELF")):
        pytest.skip("Set DFIR_TEST_LINUX_ELF to the Linux malware regression sample")
    data = Path(path).read_bytes()
    case = (analyze_sample(data, "renamed.bin"),)
    questions = [
        ("What is the SHA256 hash of the file?", [hashlib.sha256(data).hexdigest()]),
        ("What is the entry point address of the binary if the image base is 0x400000?", ["0x401e30"]),
        ("How many sections in the file contain executable code?", ["4", ".plt", ".text"]),
        ("Which function obtains its absolute path?", ["readlink", "/proc/self/exe"]),
        ("What are the names of the dropped binaries for a non-root user?", ["gvfsd-helper", "session-dbus"]),
        ("Which file is modified when a terminal session starts?", [".bashrc"]),
        ("Which technique stores strings before decrypting them?", ["Stack strings"]),
        ("What is the address of the function responsible for decrypting strings?", ["0x402b80"]),
        ("Which function deletes the original file?", ["unlink"]),
        ("What are the four embedded C2 domains?", ["status.sublineover.net", "blog.eduelects.com",
                                                     "0b3l1sk.me", "cdn.mirror-codes.net"]),
    ]
    report = render_case_report(case)
    for query, values in questions:
        result = answer_case(case, query).text
        assert all(v in result for v in values), (query, result)
        assert all(v in report for v in values)
