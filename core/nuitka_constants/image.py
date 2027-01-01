"""What all readers of program files have in common."""

import struct
from dataclasses import dataclass

X86_64, ARM64, OTHER = "x86-64", "ARM64", "other"


class BadImage(Exception):
    pass


@dataclass
class Section:
    name: str
    rva: int  # address relative to the image base
    offset: int
    size: int  # bytes that are really in the file


class Image:
    """A program file. Readers set machine, image_base and sections."""

    kind = ""
    shares_endings = True  # a text can be stored only as the end of another one
    is_cut = False  # the headers describe more data than the file has

    def unpack(self, form, at):
        """struct.error for every place outside of the file, also for numbers of 64 bits."""
        if at > len(self.data):
            raise struct.error("outside of the file")
        return struct.unpack_from(form, self.data, at)

    def present(self, offset, size):
        """How many of the bytes that a header describes are in the file."""
        if offset + size > len(self.data):
            self.is_cut = self.is_cut or size > 0
        return max(0, min(size, len(self.data) - offset))

    def section_at(self, offset):
        for section in self.sections:
            if section.offset <= offset < section.offset + section.size:
                return section
        return None

    def resource(self, kind, identifier):
        """Only PE files have resources."""
        return None
