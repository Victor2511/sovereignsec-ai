"""Read-only Windows cross-view checks for flat physical memory images."""
import struct
import re
from pathlib import PureWindowsPath
from itertools import islice

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist


class ProcessReview(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.ModuleRequirement(name="kernel", description="Windows", architectures=["Intel64"])]

    def _candidates(self, kernel, layer, active):
        # Derive dispatcher layout from an actual listed process, independently of pool tags.
        physical = self.context.layers[layer.config["memory_layer"]]
        sample = next(iter(active))
        signature = layer.read(sample, 4)
        if signature[0] != 3 or not signature[2]:
            return
        size = kernel.get_type("_EPROCESS").size
        for start in range(0, physical.maximum_address + 1, 8 << 20):
            length = min(8 << 20, physical.maximum_address + 1 - start)
            data = physical.read(start, length, pad=True)
            pos = data.find(signature)
            while pos >= 0:
                offset = start + pos
                pos = data.find(signature, pos + 4)
                if offset % 16 or offset + size > physical.maximum_address:
                    continue
                try:
                    # Empty embedded LIST_ENTRYs point back to themselves. Validate
                    # the recovered virtual base against the actual page mapping.
                    header = physical.read(offset, 0x100)
                    for delta in range(8, 0xf8, 8):
                        left, right = struct.unpack_from("<QQ", header, delta)
                        if left != right or left < 0xffff800000000000:
                            continue
                        va = (left - delta) & layer.address_mask
                        if va & 4095 != offset & 4095:
                            continue
                        if va in active:
                            break
                        if next(layer.mapping(va, 1))[2] != offset:
                            continue
                        proc = kernel.object("_EPROCESS", offset=va, absolute=True)
                        if proc.is_valid() and proc.ActiveThreads and not proc.ExitTime.QuadPart:
                            yield proc, offset, physical
                        break
                except (exceptions.InvalidAddressException, StopIteration, ValueError):
                    continue

    def _details(self, kernel, proc, offset, physical, active):
        links = kernel.get_type("_EPROCESS").relative_child_offset("ActiveProcessLinks")
        mask = self.context.layers[kernel.layer_name].address_mask
        successor = (int(proc.ActiveProcessLinks.Flink) - links) & mask
        if successor not in active:
            return
        name = utility.array_to_string(proc.ImageFileName)
        yield "hidden_process", name
        yield "physical_process", f"0x{offset:016x}"
        following = active[successor]
        short = utility.array_to_string(following.ImageFileName)
        try:
            full = PureWindowsPath(following.get_peb().ProcessParameters.ImagePathName.get_string()).name
            if full.lower().startswith(short.lower()):
                short = full
        except exceptions.InvalidAddressException:
            pass
        yield "forward_process", short
        pool = kernel.get_type("_POOL_HEADER")
        for distance in range(0x40, 0x110, 16):
            base = offset - distance
            header = self.context.object(kernel.symbol_table_name + "!_POOL_HEADER",
                                         layer_name=physical.name, offset=base)
            tag_at = base + pool.relative_child_offset("PoolTag")
            tag = physical.read(tag_at, 4)
            if (int(header.BlockSize) * 16 == (distance + kernel.get_type("_EPROCESS").size + 15) // 16 * 16
                    and tag.isascii() and tag.decode().isprintable()):
                yield "pool_tag", tag.decode()
                yield "pool_address", hex(tag_at)
                break
        try:
            yield "hidden_path", proc.get_peb().ProcessParameters.ImagePathName.get_string()
        except exceptions.InvalidAddressException:
            pass
        memory = self.context.layers[proc.add_process_layer()]
        for vad in islice(proc.get_vad_root().traverse(), 8192):
            try:
                start, end = vad.get_start(), vad.get_end()
                if not vad.get_private_memory() or end - start < 64:
                    continue
                dos = memory.read(start, 64)
                if dos[:2] != b"MZ":
                    continue
                pe = int.from_bytes(dos[60:], "little")
                if 64 <= pe <= min(65536, end - start - 3) and memory.read(start + pe, 4) == b"PE\0\0":
                    if int(vad.u.VadFlags.Protection) & 7 in (2, 3, 6, 7):
                        yield "private_pe", f"{start:#x}-{end:#x}"
                    # Variant of JPCERT/CC MalConfScan v7b. This is a partial
                    # fingerprint, not a match against their full YARA rule.
                    region = memory.read(start, min(end - start + 1, 2 << 20), pad=True)
                    marker = re.search(rb"\x83\xe6\x0f\x8b\xcf\x83\xc6\x04\x50\x8b\xd6\xe8...."
                                       rb".{0,4}\x8d\x3c\x77.{0,4}\x66\x89.\x83\xc7\x02\x4b\x75", region, re.S)
                    if marker:
                        yield "memory_family", (f"Emotet · VA {start + marker.start():#x} · similitud parcial "
                                                "con MalConfScan v7b de JPCERT/CC, pendiente de corroboración")
            except exceptions.InvalidAddressException:
                continue

    def _rows(self):
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]
        active = {p.vol.offset & layer.address_mask: p for p in pslist.PsList.list_processes(
            self.context, self.config["kernel"])}
        if active:
            for proc, offset, physical in self._candidates(kernel, layer, active):
                try:
                    for kind, value in self._details(kernel, proc, offset, physical, active):
                        yield 0, (int(proc.UniqueProcessId), kind, str(value))
                except (exceptions.InvalidAddressException, ValueError):
                    continue

    def run(self):
        return renderers.TreeGrid([("PID", int), ("Kind", str), ("Value", str)], self._rows())
