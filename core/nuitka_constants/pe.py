"""The few parts of a PE file that are needed to find the constants."""

import struct

from .image import OTHER, X86_64, BadImage, Image, Section

_MACHINE_X64 = 0x8664
RT_RCDATA = 10

_MAX_SECTIONS = 96
_MAX_RESOURCES = 4096


class NotPE(BadImage):
    pass


class PE(Image):
    kind = "PE"
    shares_endings = False

    def __init__(self, data):
        self.data = data
        try:
            self._read()
        except struct.error:
            raise NotPE("headers are cut short") from None

    def _read(self):
        data = self.data
        if data[:2] != b"MZ":
            raise NotPE("no MZ signature")
        header = struct.unpack_from("<I", data, 0x3C)[0]
        if data[header:header + 4] != b"PE\0\0":
            raise NotPE("no PE signature")
        machine, count = struct.unpack_from("<HH", data, header + 4)
        optional_size = struct.unpack_from("<H", data, header + 20)[0]
        optional = header + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        if magic not in (0x10B, 0x20B):
            raise NotPE("unknown optional header")
        wide = magic == 0x20B
        self.machine = X86_64 if wide and machine == _MACHINE_X64 else OTHER
        self.image_base = struct.unpack_from("<Q" if wide else "<I", data, optional + (24 if wide else 28))[0]
        directories = optional + (112 if wide else 96)
        self._resources = (0, 0)
        if struct.unpack_from("<I", data, directories - 4)[0] > 2:
            self._resources = struct.unpack_from("<II", data, directories + 16)
        if count > _MAX_SECTIONS:
            raise NotPE("too many sections")
        self.sections = []
        for number in range(count):
            name, _, rva, size, offset = struct.unpack_from("<8sIIII", data, optional + optional_size + 40 * number)
            self.sections.append(Section(name.rstrip(b"\0").decode("latin-1"), rva, offset, self.present(offset, size)))

    def offset(self, rva):
        for section in self.sections:
            if section.rva <= rva < section.rva + section.size:
                return section.offset + rva - section.rva
        return None

    def resource(self, kind, identifier):
        """File offset and declared size of the first resource with these numbers."""
        base = self.offset(self._resources[0]) if self._resources[0] else None
        if base is None:
            return None
        try:
            for table in self._entries(base, 0, kind):
                for languages in self._entries(base, table, identifier):
                    for leaf in self._entries(base, languages, None, tables=False):
                        rva, size = struct.unpack_from("<II", self.data, base + leaf)
                        offset = self.offset(rva)
                        if offset is not None:
                            return offset, size
        except struct.error:
            pass
        return None

    def _entries(self, base, table, wanted, tables=True):
        named, numbered = struct.unpack_from("<HH", self.data, base + table + 12)
        for number in range(min(named + numbered, _MAX_RESOURCES)):
            name, target = struct.unpack_from("<II", self.data, base + table + 16 + 8 * number)
            if wanted in (None, name) and bool(target & 0x80000000) == tables:
                yield target & 0x7FFFFFFF
