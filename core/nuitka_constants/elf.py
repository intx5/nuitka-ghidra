"""The few parts of an ELF file that are needed to find the constants."""

import struct

from .image import ARM64, OTHER, X86_64, BadImage, Image, Section

_MACHINES = {62: X86_64, 183: ARM64}
_LOAD = 1
_NO_BYTES = 8  # type of .bss
_MAX_SEGMENTS, _MAX_SECTIONS, _MAX_NAME = 256, 1024, 256


class ELF(Image):
    kind = "ELF"

    def __init__(self, data):
        self.data = data
        try:
            self._read()
        except struct.error:
            raise BadImage("the ELF headers are cut short") from None

    def _read(self):
        wide, order = self.data[4:5], self.data[5:6]
        if wide not in (b"\1", b"\2") or order != b"\1":
            raise BadImage("unknown kind of ELF file")
        wide = wide == b"\2"
        header = self.unpack("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", 16)
        _, machine, _, _, segments, sections, _, _, segment_size, segment_count, section_size, section_count, names = header
        self.machine = _MACHINES.get(machine, OTHER) if wide else OTHER
        if segment_count > _MAX_SEGMENTS:
            raise BadImage("too many segments")
        # The segments decide what is loaded, as for the system. Programs work without sections.
        loaded = []
        for number in range(segment_count):
            at = segments + number * segment_size
            if wide:
                kind, _, offset, address, _, size = self.unpack("<IIQQQQ", at)
            else:
                kind, offset, address, _, size = self.unpack("<IIIII", at)
            if kind == _LOAD:
                loaded.append((address, offset, self.present(offset, size)))
        if not loaded:
            raise BadImage("the ELF file has no segments to load")
        self.image_base = min(address for address, _, _ in loaded) & ~0xFFF
        self.sections = [Section("", address - self.image_base, offset, size) for address, offset, size in loaded]
        try:
            named = self._named(wide, sections, section_size, section_count, names)
        except struct.error:
            named = []
        self.sections = named + self.sections  # the first match counts, so names come first

    def _named(self, wide, table, entry_size, count, names):
        """The sections that lie inside of a segment, at the address that the segment gives them."""
        rows = [self.unpack("<IIQQQQ" if wide else "<IIIIII", table + number * entry_size)
                for number in range(min(count, _MAX_SECTIONS))] if table else []
        start = rows[names][4] if names < len(rows) else 0
        found = []
        for name, kind, _, address, offset, size in rows:
            segment = self.section_at(offset)
            rva = address - self.image_base
            if kind == _NO_BYTES or segment is None or offset + size > segment.offset + segment.size \
                    or rva - segment.rva != offset - segment.offset:
                continue
            raw = self.data[start + name:start + name + _MAX_NAME].partition(b"\0")[0] if start else b""
            found.append(Section(raw.decode("latin-1"), rva, offset, size))
        return found
