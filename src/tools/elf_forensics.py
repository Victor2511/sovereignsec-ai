"""Bounded, read-only ELF triage. Addresses refer to the linked image."""
from collections import defaultdict
from io import BytesIO
import re

from Cryptodome.Cipher import AES
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

LABELS = {
    "elf_format": "Formato ELF", "elf_entry": "Punto de entrada", "elf_base": "Base enlazada",
    "elf_exec_sections": "Secciones con bytes y SHF_EXECINSTR",
    "elf_selfpath": "Función candidata para resolver la ruta",
    "elf_delete": "Función candidata para eliminar el archivo",
    "elf_stack": "Construcción de cadenas", "elf_decoder": "Rutina candidata de descifrado",
    "linux_user_copy": "Nombre candidato de copia bajo el perfil de usuario", "linux_shell_init": "Archivo de inicio de shell recuperado",
    "linux_c2_domain": "Dominio embebido candidato a C2",
}
_STACK_WRITE = re.compile(r"byte ptr \[(rsp|rbp)(?: ([+-]) (0x[\da-f]+|\d+))?\], (?:0x[\da-f]+|\d+)$")


def _decode_literal(elf, registers, stack):
    """Test a bounded AES-CBC / byte-rotation layout against literal SysV arguments."""
    length = registers.get("esi", 0)
    used = registers.get("edx", 0)
    key_length = registers.get("r8d", 0)
    if not (0 < length <= 2048 and length % 16 == 0 and 8 < used <= length
            and 0 < key_length <= 32 and "ecx" in registers and len(stack) == length):
        return None
    start = min(stack)
    if max(stack) - start + 1 != length:
        return None
    offset = next(elf.address_offsets(registers["ecx"], key_length), None)
    if offset is None:
        return None
    elf.stream.seek(offset)
    key = elf.stream.read(key_length)
    if len(key) != key_length:
        return None
    block = bytes(stack[i] for i in range(start, start + length))
    plain = AES.new(key.ljust(32, b"\0"), AES.MODE_CBC, bytes(16)).decrypt(block)
    shift = used % 8 or 4
    value = bytes(((v << shift) | (v >> (8 - shift))) & 255 for v in plain[8:used])
    value = value.partition(b"\0")[0]
    if not re.fullmatch(rb"[ -~]{4,255}", value):
        return None
    return value.decode("ascii")


def _plt_symbols(elf):
    """Resolve traditional x86-64 PLT stubs by their RIP-relative jump slot."""
    plt = elf.get_section_by_name(".plt")
    relocs = elf.get_section_by_name(".rela.plt")
    if (plt is None or relocs is None or plt.compressed or plt["sh_size"] > 65536
            or relocs["sh_type"] != "SHT_RELA" or relocs["sh_entsize"] < 24
            or relocs.num_relocations() > 4096):
        return {}
    symbols = elf.get_section(relocs["sh_link"])
    if symbols is None or symbols["sh_type"] != "SHT_DYNSYM" or symbols["sh_entsize"] < 24:
        return {}
    slots = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name for r in relocs.iter_relocations()
             if r["r_info_sym"] < symbols.num_symbols()}
    table = plt.data()
    result = {}
    for offset in range(0, len(table) - 5, 16):
        if table[offset:offset + 2] == b"\xff\x25":
            address = plt["sh_addr"] + offset
            slot = address + 6 + int.from_bytes(table[offset+2:offset+6], "little", signed=True)
            if slot in slots:
                result[address] = slots[slot]
    return result


def _stack_calls(code, address, elf, import_sites):
    calls = defaultdict(list)
    stack, registers = {}, {}
    register_names = {"rsi": "esi", "rdx": "edx", "rcx": "ecx", "r8": "r8d",
                      "esi": "esi", "edx": "edx", "ecx": "ecx", "r8d": "r8d"}
    last_write = -1
    disasm = Cs(CS_ARCH_X86, CS_MODE_64)
    plt = _plt_symbols(elf)
    for pc, _, op, args in disasm.disasm_lite(code, address):
        dest, _, src = args.partition(", ")
        if dest in register_names and op not in {"test", "cmp"}:
            reg = register_names[dest]
            registers.pop(reg, None)
            if op == "mov" and re.fullmatch(r"0x[0-9a-f]+|[0-9]+", src):
                registers[reg] = int(src, 0)
        match = _STACK_WRITE.fullmatch(args) if op == "mov" else None
        if match:
            displacement = int(match[3] or "0", 0) * (-1 if match[2] == "-" else 1)
            stack[(match[1], displacement)] = int(src, 0)
            last_write = pc
        if op == "call" and args.startswith("0x"):
            target = int(args, 16)
            if target in plt and len(import_sites[plt[target]]) < 4:
                import_sites[plt[target]].append(hex(pc))
            if len(stack) >= 8 and pc - last_write <= 64 and address <= target < address + len(code):
                literal = _decode_literal(elf, registers, {d: v for (r, d), v in stack.items() if r == "rsp"})
                calls[target].append((pc, literal))
        if op.startswith(("j", "ret", "call")):
            stack.clear()
            registers.clear()
    return {target: sites for target, sites in calls.items() if len(sites) >= 2}


def _indicators(sites, target, add):
    previous = ""
    last_pc = 0
    for pc, value in sites:
        ref = f".text · llamada {pc:#x} → {target:#x} · literal reconstruido AES-CBC y rotación"
        if value:
            if value == "/proc/self/exe":
                add("elf_selfpath", value, ref)
            elif value in {".bashrc", ".zshrc", ".profile", ".bash_profile"}:
                add("linux_shell_init", value, ref)
            elif re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+(?:com|net|org|info|biz|io|me|[a-z]{2})", value, re.I):
                add("linux_c2_domain", value, ref + " · comunicación sin corroborar", True)
            elif re.fullmatch(r"\.[\w.-]+/(?:[\w.-]+/)+[\w-]+", value):
                add("linux_user_copy", value.rsplit("/", 1)[1], f"{ref} · {value}", True)
            elif (pc - last_pc < 512 and re.fullmatch(r"\.[\w.-]+/[.\w/-]+", previous)
                  and re.fullmatch(r"[a-zA-Z0-9]+-[a-zA-Z0-9-]+", value)):
                add("linux_user_copy", value, f"{ref} · directorio adyacente {previous} en {last_pc:#x}", True)
        previous, last_pc = value or "", pc


def inspect_elf(data, evidence, origin):
    def add(kind, value, ref, inferred=False):
        evidence.add(kind, value, f"{origin} · ELF local · {ref}",
                     certainty="inferred" if inferred else "observed")

    try:
        elf = ELFFile(BytesIO(data))
        if elf.num_sections() > 4096 or elf.num_segments() > 4096:
            raise ValueError("tabla excesiva")
        add("file_type", "ELF", "cabecera ELF")
        add("elf_format", f"ELF{elf.elfclass} {elf['e_machine']} {elf['e_type']}", "cabecera ELF")
        if elf["e_entry"]:
            add("elf_entry", hex(elf["e_entry"]), "e_entry")
        loads = [s["p_vaddr"] - s["p_offset"] for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        if loads:
            add("elf_base", hex(min(loads)), "PT_LOAD · mínimo p_vaddr − p_offset")
        names = []
        imports = []
        import_sites = defaultdict(list)
        for section in elf.iter_sections():
            if section["sh_flags"] & 4 and section["sh_type"] != "SHT_NOBITS" and section["sh_size"]:
                if section["sh_offset"] + section["sh_size"] > len(data):
                    raise ValueError("sección truncada")
                names.append(section.name or "(sin nombre)")
            if section["sh_type"] == "SHT_DYNSYM" and section["sh_entsize"] and section.num_symbols() <= 65536:
                for sym in section.iter_symbols():
                    if sym["st_shndx"] != "SHN_UNDEF":
                        continue
                    if sym.name in {"readlink", "readlinkat", "realpath", "unlink", "unlinkat", "remove"}:
                        kind = "elf_delete" if sym.name in {"unlink", "unlinkat", "remove"} else "elf_selfpath"
                        imports.append((kind, sym.name, section.name))
            if (section.name == ".text" and section["sh_flags"] & 4 and elf["e_machine"] == "EM_X86_64"
                    and section["sh_size"] <= 1024 * 1024 and not section.compressed):
                for target, sites in _stack_calls(section.data(), section["sh_addr"], elf, import_sites).items():
                    ref = f".text · {len(sites)} llamadas tras escrituras inmediatas en pila · primera en {sites[0][0]:#x}"
                    add("elf_stack", "Stack strings", ref, True)
                    if any(value for _, value in sites):
                        add("elf_decoder", hex(target), ref, True)
                    _indicators(sites, target, add)
        for kind, symbol, section_name in imports:
            sites = ", ".join(import_sites[symbol])
            detail = f" · llamadas a la PLT en {sites}" if sites else ""
            add(kind, symbol, f"{section_name}{detail} · argumento y ejecución sin verificar", True)
        if elf.num_sections():
            add("elf_exec_sections", str(len(names)), "SHF_EXECINSTR · " + ", ".join(names))
        else:
            evidence.limitations.append("ELF sin tabla de secciones disponible.")
    except (ELFError, ValueError, IndexError, KeyError, OSError, OverflowError):
        evidence.limitations.append("Análisis ELF parcial: cabecera o tabla ilegible, truncada o fuera de límites.")
