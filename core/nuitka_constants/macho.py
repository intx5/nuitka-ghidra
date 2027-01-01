"""The few parts of a Mach-O file that are needed to find the constants."""

import struct

from .image import ARM64, OTHER, X86_64, BadImage, Image, Section

_MACHINES = {0x1000007: X86_64, 0x100000C: ARM64}
_SEGMENT = 0x19
_NO_BYTES = {1, 12, 18}  # types of sections that are only zeros in memory
_MAX_COMMANDS, _MAX_SECTIONS = 4096, 1024


class MachO(Image):
    kind = "Mach-O"

    def __init__(self, data):
        self.data = data
        try:
            self._read()
        except struct.error:
            raise BadImage("the Mach-O headers are cut short") from None

    def _read(self):
        _, machine, _, _, count, _ = self.unpack("<IIIIII", 0)
        self.machine = _MACHINES.get(machine, OTHER)
        if count > _MAX_COMMANDS:
            raise BadImage("too many load commands")
        self.image_base, self.sections, at = None, [], 32
        for _ in range(count):
            command, size = self.unpack("<II", at)
            if size < 8:
                raise BadImage("a load command has no size")
            if command == _SEGMENT:
                self._segment(at)
            at += size
        if self.image_base is None:
            raise BadImage("the Mach-O file has no __TEXT segment")
        for section in self.sections:
            section.rva -= self.image_base

    def _segment(self, at):
        name, address, _, _, _, _, _, count, _ = self.unpack("<16sQQQQIIII", at + 8)
        if name.rstrip(b"\0") == b"__TEXT" and self.image_base is None:
            self.image_base = address
        for number in range(count):
            if len(self.sections) >= _MAX_SECTIONS:
                raise BadImage("too many sections")
            section, segment, address, size, offset, _, _, _, flags = self.unpack(
                "<16s16sQQIIIII", at + 72 + 80 * number)
            if flags & 0xFF not in _NO_BYTES:
                label = ",".join(part.rstrip(b"\0").decode("latin-1") for part in (segment, section))
                self.sections.append(Section(label, address, offset, self.present(offset, size)))
