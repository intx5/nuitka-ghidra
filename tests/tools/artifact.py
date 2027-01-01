"""Read-only checks on the sample binaries that we compile ourselves.

This proves that a test binary and its symbols come from one compilation, and
records where Nuitka placed the constants blob. It compares the binary with the
blob file of the same build; it does not parse constants.

No sample binary is ever executed.
"""

from __future__ import annotations

import hashlib
import re
import struct
import uuid
import zlib
from pathlib import Path

import pefile

PDB_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
RT_RCDATA = 10
# Definition of a compiled Python function body in Nuitka's generated C code:
# "impl_..." for functions, "..._context" for generators and coroutines.
BODY_DEFINITION = re.compile(
    rb"^static PyObject \*(impl_[^\s(]+|[^\s(]+_context)\([^;{]*\{", re.M
)


class ArtifactError(Exception):
    """The build output breaks a rule that the ground truth depends on."""


def test_file(folder: Path) -> Path:
    """The program without symbols."""
    (found,) = (Path(folder) / "test").iterdir()
    return found


def image_base(program: Path) -> int:
    """The address that all addresses in the symbols of a program count from."""
    data = Path(program).read_bytes()
    if data[:2] == b"MZ":
        with pefile.PE(data=data, fast_load=True) as pe:
            return pe.OPTIONAL_HEADER.ImageBase
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return 0x100000000  # every 64 bit Mach-O program
    if data[:4] != b"\x7fELF" or struct.unpack_from("<H", data, 16)[0] != 3:
        raise ArtifactError("not a PE, Mach-O or position independent ELF program")
    return 0


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pdb_guid(data: bytes) -> str:
    """GUID from the PDB info stream (stream 1 of the MSF container)."""
    if not data.startswith(PDB_MAGIC):
        raise ArtifactError("not an MSF 7.00 PDB")
    block_size, _, block_count, dir_size, _, map_block = struct.unpack_from(
        "<6I", data, len(PDB_MAGIC)
    )
    if block_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
        raise ArtifactError(f"bad PDB block size {block_size}")

    def block(index: int) -> bytes:
        if index >= block_count or (index + 1) * block_size > len(data):
            raise ArtifactError(f"PDB block {index} is out of range")
        return data[index * block_size : (index + 1) * block_size]

    def blocks_for(size: int) -> int:
        return 0 if size == 0xFFFFFFFF else -(-size // block_size)

    dir_blocks = blocks_for(dir_size)
    if dir_blocks * 4 > block_size:
        # The directory map itself spans several blocks in very large PDBs.
        map_bytes = b"".join(
            block(map_block + i) for i in range(blocks_for(dir_blocks * 4))
        )
    else:
        map_bytes = block(map_block)
    directory = b"".join(
        block(i) for i in struct.unpack_from(f"<{dir_blocks}I", map_bytes)
    )
    stream_count = struct.unpack_from("<I", directory)[0]
    if stream_count < 2 or 4 + stream_count * 4 > dir_size:
        raise ArtifactError("PDB has no info stream")
    sizes = struct.unpack_from(f"<{stream_count}I", directory, 4)
    first = 4 + stream_count * 4 + blocks_for(sizes[0]) * 4
    info = block(struct.unpack_from("<I", directory, first)[0])
    return str(uuid.UUID(bytes_le=info[12:28]))


def exe_pdb_guid(pe: pefile.PE) -> str | None:
    """GUID that the linker stored in the executable for its PDB."""
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        raw = pe.get_data(entry.struct.AddressOfRawData, entry.struct.SizeOfData)
        if raw[:4] == b"RSDS" and len(raw) >= 20:
            return str(uuid.UUID(bytes_le=raw[4:20]))
    return None


def debug_file_pointers(pe: pefile.PE) -> list[int]:
    """RVAs of the file offset field in each debug directory entry.

    Stripping moves data inside the file, so strip has to update this field.
    It is not a memory address and does not affect the loaded program.
    """
    return [
        pe.get_rva_from_offset(
            entry.struct.get_field_absolute_offset("PointerToRawData")
        )
        for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", [])
    ]


def loaded_sections(pe: pefile.PE) -> list[dict]:
    """Every section that holds code or data, without debug sections."""
    moved = debug_file_pointers(pe)
    result = []
    for section in pe.sections:
        # Long COFF names ("/4") are DWARF sections, which strip removes.
        name = section.Name.rstrip(b"\0").decode("latin-1")
        if name.startswith("/") or name.startswith(".debug"):
            continue
        data = bytearray(section.get_data()[: section.Misc_VirtualSize])
        for rva in moved:
            start = rva - section.VirtualAddress
            if 0 <= start <= len(data) - 4:
                data[start : start + 4] = bytes(4)
        result.append(
            {
                "name": name,
                "rva": section.VirtualAddress,
                "virtual_size": section.Misc_VirtualSize,
                "sha256": sha256(bytes(data)),
            }
        )
    return result


def require_same_code(original: pefile.PE, stripped: pefile.PE) -> list[dict]:
    """Fail unless code and data have the same bytes at the same addresses."""

    def compared(pe: pefile.PE) -> list[dict]:
        # Nuitka adds resources after stripping. That rewrites .rsrc and may move
        # .reloc, which comes after it. No symbol points into either of them.
        return [s for s in loaded_sections(pe) if s["name"] not in (".rsrc", ".reloc")]

    before, after = compared(original), compared(stripped)
    if before != after:
        changed = [s["name"] for s in [*before, *after] if s not in before or s not in after]
        raise ArtifactError(f"code or data changed in {sorted(set(changed))}")
    for field in ("AddressOfEntryPoint", "ImageBase"):
        if getattr(original.OPTIONAL_HEADER, field) != getattr(
            stripped.OPTIONAL_HEADER, field
        ):
            raise ArtifactError(f"{field} changed")
    return after


def resource_rcdata(pe: pefile.PE, wanted_id: int) -> bytes | None:
    for kind in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []):
        if kind.id != RT_RCDATA:
            continue
        for entry in kind.directory.entries:
            if entry.id == wanted_id:
                leaf = entry.directory.entries[0].data.struct
                return pe.get_data(leaf.OffsetToData, leaf.Size)
    return None


def locate_blob(pe: pefile.PE, image: bytes, blob: bytes) -> dict:
    """Find the exact blob of this build inside the executable."""
    offset = image.find(blob)
    if offset < 0:
        raise ArtifactError("the blob of this build is not in the executable")
    if image.find(blob, offset + 1) >= 0:
        raise ArtifactError("the blob occurs more than once")
    rva = pe.get_rva_from_offset(offset)
    section = pe.get_section_by_rva(rva)
    crc, size = struct.unpack_from("<II", blob)
    return {
        "size": len(blob),
        "sha256": sha256(blob),
        "file_offset": offset,
        "rva": rva,
        "section": section.Name.rstrip(b"\0").decode("latin-1"),
        "is_rcdata_3": resource_rcdata(pe, 3) == blob,
        "has_crc_size_header": size == len(blob) - 8
        and crc == zlib.crc32(blob[8:]) & 0xFFFFFFFF,
        "first_32_bytes": blob[:32].hex(" "),
        "last_8_bytes": blob[-8:].hex(" "),
    }


def body_names(c_files: list[Path]) -> list[str]:
    """Names of all compiled Python function bodies in the generated C code."""
    names: set[bytes] = set()
    for path in c_files:
        names.update(BODY_DEFINITION.findall(path.read_bytes()))
    return sorted(name.decode("ascii") for name in names)


def names_present(names: list[str], data: bytes) -> list[str]:
    """Names that occur in data as symbol strings.

    GCC may append a suffix such as ".constprop.0" to a cloned function.
    """
    # Every word once, because a large program has thousands of names and a PDB of many MB.
    words = b"".join(set(re.findall(rb"[A-Za-z0-9_$]+[\0.]", data)))
    found = []
    for name in names:
        raw = name.encode("ascii")
        if raw + b"\0" in words or raw + b"." in words:
            found.append(name)
    return found
