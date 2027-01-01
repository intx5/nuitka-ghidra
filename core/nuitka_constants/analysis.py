"""Find the constants in a program, decide how to read them, and say why."""

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, replace

from .decoder import LAYOUTS, Limits, decode_block, text_value
from .elf import ELF
from .image import OTHER, BadImage
from .macho import MachO
from .pe import PE, RT_RCDATA

SCHEMA_VERSION = 3

_FIRST_BLOCK = b".bytecode\0"
_MAX_NAME = 4096
_MAX_CANDIDATES = 64
_END_WINDOW, _END_ROW = 256, 8
_CONSTANTS_RESOURCE, _ONEFILE_RESOURCE = 3, 27
_ONEFILE_MARKER = "NUITKA_ONEFILE_PARENT"
_FORMATS = {b"MZ": PE, b"\x7fELF": ELF, b"\xcf\xfa\xed\xfe": MachO}
_UNIVERSAL = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
_MAX_ARCHITECTURES = 32  # Java classes start with the same four bytes, but have a larger number here
_PROGRAM_MARKERS = (b"nuitka_module_loader", b"compiled_function", b"__nuitka_binary_dir")


def is_program(start):
    """Whether a file that starts with these bytes can be a program that is read here."""
    return any(start.startswith(magic) for magic in _FORMATS)


def _open(data):
    for magic, reader in _FORMATS.items():
        if data.startswith(magic):
            return reader(data)
    if data.startswith(_UNIVERSAL) and len(data) >= 8 and 0 < struct.unpack_from(">I", data, 4)[0] <= _MAX_ARCHITECTURES:
        raise BadImage("it is a universal Mach-O file with several programs. Extract one of them first, "
                       "for example with lipo -thin arm64")
    raise BadImage("not a PE, ELF or 64 bit Mach-O file")


@dataclass
class _Block:
    name: bytes
    offset: int  # of the name
    data: int
    end: int  # of the constants, where the end mark should be
    size: int
    count: int
    sound: bool = True  # the end mark is where the size says


def _read_block(blob, at, limit):
    """The block at `at`, or None if there cannot be one."""
    stop = blob.find(b"\0", at, min(limit, at + _MAX_NAME + 1))
    if stop < 0 or stop + 7 > limit:
        return None
    size, count = struct.unpack_from("<IH", blob, stop + 1)
    if size < 3:
        return None
    end = stop + 4 + size
    sound = end < limit and blob[end] == 0x2E
    return _Block(blob[at:stop], at, stop + 7, end, size, count, sound)


def _walk(blob, at, limit, maximum):
    """All sound blocks in a row, and where they stop."""
    blocks = []
    while at < limit and len(blocks) < maximum:
        block = _read_block(blob, at, limit)
        if block is None or not block.sound:
            break
        blocks.append(block)
        at = block.end + 1
    return blocks, at


def _is_checked(blob):
    """Whether the blob starts with the right checksum and size."""
    crc, size = struct.unpack_from("<II", blob)
    return 0 < size <= len(blob) - 8 and zlib.crc32(blob[8:8 + size]) == crc


def _readable(name):
    try:
        return bool(name) and name.decode("utf-8").isprintable()
    except UnicodeDecodeError:
        return False


def find_names(data, names, endings):
    """(name, offset) for every one of the names that is a C string somewhere in the data.

    With `endings`, it can also be the end of a longer one. Linkers for ELF store such a text only once.
    """
    names = set(names) - {b""}
    sizes = {last: sorted({len(name) for name in names if name[-1] == last}) for last in {name[-1] for name in names}}
    for match in re.finditer(rb"[^\0]+", data):
        text, end = match.group(), match.end()
        for size in (sizes.get(text[-1], ()) if endings else (len(text),)):
            if size > len(text):
                break
            if text[len(text) - size:] in names:
                yield text[len(text) - size:], end - size


class _Analysis:
    image = None

    def __init__(self, data, name, limits):
        self.data, self.limits = data, limits
        self.issues, self.evidence = [], []
        self.result = {
            "schema_version": SCHEMA_VERSION,
            "status": None,
            "message": "",
            "file": {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                     "format": None, "machine": None},
            "version": {"layout": None, "structure": "NONE", "integrity": "UNCHECKED", "evidence": self.evidence},
            "blob": None,
            "totals": {"blocks": 0, "declared": 0, "decoded": 0},
            "issues": self.issues,
            "blocks": [],
        }

    def finish(self, status, message):
        self.result["status"], self.result["message"] = status, message
        return self.result

    def issue(self, code, message, offset=None, module=None):
        self.issues.append({"code": code, "message": message, "module": module, "offset": offset})

    def prove(self, check, passed, detail):
        self.evidence.append({"check": check, "passed": passed, "detail": detail})

    def run(self):
        try:
            self.image = _open(self.data)
        except BadImage as error:
            return self.finish("UNKNOWN_FORMAT", f"The file cannot be read: {error}.")
        self.result["file"].update(format=self.image.kind, machine=self.image.machine)
        found = self.in_resource() or self.in_section()
        if not found:
            return self.no_blob()
        if self.image.machine == OTHER:
            return self.finish("UNSUPPORTED", "Nuitka constants found, but only x86-64 programs, and ARM64 programs "
                                              "for Linux and macOS, are supported.")
        return self.decode(*found)

    # Finding the blob

    def names_in(self, data, names):
        """Which of the names the program has as a text. The empty one does not count as missing."""
        missing = set(names) - {b""}
        for name, _ in find_names(data, missing, self.image.shares_endings):
            missing.discard(name)
            if not missing:
                break
        return set(names) - missing

    def in_resource(self):
        """Up to 4.0 on Windows: resource 3 holds a checksum, a size and the blocks."""
        place = self.image.resource(RT_RCDATA, _CONSTANTS_RESOURCE)
        if not place:
            return None
        offset, declared = place
        section = self.image.section_at(offset)
        blob = self.data[offset:min(offset + declared, section.offset + section.size)]
        if len(blob) < 8:
            return None
        valid = _is_checked(blob)
        end = 8 + struct.unpack_from("<I", blob, 4)[0] if valid else len(blob)
        blocks, stop = _walk(blob, 8, end, self.limits.blocks)
        if not blocks and not blob.startswith(_FIRST_BLOCK, 8):
            return None
        self.prove("container", True, "blob with checksum header in resource RCDATA 3, as in Nuitka up to 4.0")
        self.prove_checksum(blob, valid)
        if len(blob) < declared:
            self.issue("truncated", f"Only {len(blob)} of {declared} bytes are in the file.", len(blob))
        return offset, blob[:end], blocks, stop, valid

    def prove_checksum(self, blob, valid):
        crc, size = struct.unpack_from("<II", blob)
        self.prove("crc32", valid, f"stored {crc:08x} over {size} bytes")
        if not valid:
            self.issue("crc_mismatch", "The checksum is wrong, so any value may be damaged.", 0)

    def in_section(self):
        """The blocks inside a section. Up to 4.0, the checksum and the size stand in front of them."""
        found, at = [], -1
        for _ in range(_MAX_CANDIDATES):
            at = self.data.find(_FIRST_BLOCK, at + 1)
            if at < 0:
                break
            section = self.image.section_at(at)
            if not section:
                continue
            blob = self.data[at:section.offset + section.size]
            blocks, stop = _walk(blob, 0, len(blob), self.limits.blocks)
            if blocks:
                found.append(self.header_before(at, section, blocks, stop) or (at, blob, blocks, stop, None))
                at += stop - 1
        if not found:
            return None
        if len(found) > 1:
            places = ", ".join(hex(item[0]) for item in found)
            self.issue("several_blobs", f"More than one constants blob, at file offsets {places}; the largest is shown.")
        best = max(found, key=lambda item: item[3])
        _, blob, _, _, valid = best
        if valid is None:
            self.prove("container", True, "blocks without header in a section, as in Nuitka since 4.1")
        else:
            self.prove("container", True, "blob with checksum header in a section, as in Nuitka up to 4.0")
            self.prove_checksum(blob, valid)
        return best

    def header_before(self, at, section, blocks, stop):
        """The same place seen from its header, None if there is none.

        A header is only accepted if the checksum or the size fits the blocks.
        """
        if at - 8 < section.offset:
            return None
        blob = self.data[at - 8:section.offset + section.size]
        valid, size = _is_checked(blob), struct.unpack_from("<I", blob, 4)[0]
        if not valid and size != stop:
            return None
        blob = blob[:8 + size]
        blocks, stop = _walk(blob, 8, len(blob), self.limits.blocks)
        return at - 8, blob, blocks, stop, valid

    def no_blob(self):
        payload = self.image.resource(RT_RCDATA, _ONEFILE_RESOURCE)
        marker = _ONEFILE_MARKER
        if (payload and self.data[payload[0]:payload[0] + 3] in (b"KAX", b"KAY")) or any(
                marker.encode(encoding) in self.data for encoding in ("ascii", "utf-16-le")):
            how = ("Extract its content first, with python -m nuitka_constants.onefile, and analyze the program inside."
                   if self.image.kind == "PE" else "Its content must be extracted first, which this tool can only do for "
                                                   "Windows programs.")
            return self.finish("ONEFILE", f"This is a Nuitka onefile program. {how}")
        if sum(marker in self.data for marker in _PROGRAM_MARKERS) >= 2:
            return self.finish("NUITKA_NO_CONSTANTS", "Looks like a Nuitka program, but no readable constants were found.")
        return self.finish("NOT_NUITKA", "No sign of Nuitka in this file.")

    # Reading the blob

    def decode(self, offset, blob, blocks, stop, checksum):
        headerless = checksum is None
        if self.image.is_cut and not checksum and not any(issue["code"] == "truncated" for issue in self.issues):
            self.issue("truncated", "The file is shorter than its headers say, so blocks may be missing.")
        outside = self.names_in(self.data[:offset] + self.data[offset + stop:], [b.name for b in blocks]) if headerless else ()
        readings = self.readings(blob, blocks, LAYOUTS if headerless else LAYOUTS[:1])
        layout, constants = self.choose(blocks, readings)
        for block, (values, problem) in zip(blocks, constants):
            self.add_block(block, values, problem)
        self.prove("constants_match_counts", all(not problem for _, problem in constants),
                   f"{sum(not problem for _, problem in constants)} of {len(blocks)} blocks decoded exactly")
        if headerless:
            unused = [block for block in blocks if block.name not in outside | {b""}]
            self.prove("names_in_program", not unused,
                       f"{len(blocks) - len(unused)} of {len(blocks)} block names are also strings of the program")
            for block in unused:
                self.issue("name_not_in_program", "No string of the program has this block name.",
                           block.offset, self.name(block.name)["value"])
        stop = self.check_end(blob, blocks, stop, layout, headerless)
        self.describe(offset, stop, blob)
        version = self.result["version"]
        version["layout"] = layout
        if layout:
            # The structure of a blob without checksum can be confirmed later, by the calls
            # that load it. Its values stay unchecked in any case.
            version["structure"] = "CONFIRMED" if checksum and not self.issues else "LIKELY"
            version["integrity"] = "CHECKED" if checksum else "UNCHECKED"
        if layout is None or any(issue["code"] == "several_blobs" for issue in self.issues):
            return self.finish("AMBIGUOUS", "The constants cannot be read in one certain way.")
        if self.issues:
            return self.finish("PARTIAL", "Some constants could not be read or may be damaged; see issues.")
        return self.finish("OK", "All constants were read.")

    def readings(self, blob, blocks, layouts):
        readings = {}
        for layout in layouts:
            limits = replace(self.limits)
            readings[layout] = [
                decode_block(blob, block.data, block.end, block.count, layout, limits) for block in blocks]
        return readings

    def choose(self, blocks, readings):
        """Blocks that only one layout can read decide. Returns the layout and the constants."""
        if len(readings) == 1:
            return next(iter(readings.items()))
        votes = {layout: 0 for layout in readings}
        for pair in zip(*readings.values()):
            fits = [layout for layout, (_, problem) in zip(readings, pair) if not problem]
            if len(fits) == 1:
                votes[fits[0]] += 1
        winners = [layout for layout, count in votes.items() if count]
        self.prove("layout_votes", len(winners) == 1,
                   "; ".join(f"{count} blocks fit only layout {layout}" for layout, count in votes.items()))
        if len(winners) == 1:
            return winners[0], readings[winners[0]]
        self.issue("layout_unclear", "The blocks do not show which layout is right.")
        agreed = []
        for first, second in zip(*readings.values()):
            if first == second:
                agreed.append(first)
            else:
                agreed.append(([], {"code": "layouts_disagree", "offset": None,
                                    "message": "The layouts give different constants for this block."}))
        return None, agreed

    def check_end(self, blob, blocks, stop, layout, headerless):
        """Say so if blocks may be missing after the last one. Returns the real end."""
        if len(blocks) >= self.limits.blocks:
            self.issue("limit", "Too many blocks.", stop)
            return stop
        if not headerless and stop == len(blob):
            return stop
        broken = _read_block(blob, stop, len(blob))
        if broken and headerless and not (
                _readable(broken.name) and broken.name in self.names_in(self.data, [broken.name])):
            broken = None
        if broken:
            self.issue("bad_block_size", "The size of this block is wrong or the data is cut short.",
                       broken.offset, self.name(broken.name)["value"])
            values, problem = [], None
            if layout:
                values, problem = decode_block(
                    blob, broken.data, len(blob), broken.count, layout, replace(self.limits))
                if problem and problem["code"] == "count_mismatch":
                    problem = None
            self.add_block(broken, values, problem, complete=False)
        elif not headerless:
            self.issue("bad_block", "There is data here that is not a block.", stop)
        elif any(blob[stop:stop + -stop % 8]):
            self.issue("unclean_end", "The data after the last block does not look like the end.", stop)
        if headerless and layout:
            self.look_for_lost_blocks(blob, stop, layout)
            if not broken:
                self.look_for_lost_constants(blob, stop, layout)
        return stop

    def look_for_lost_blocks(self, blob, stop, layout):
        limits = replace(self.limits)
        for number, match in enumerate(re.finditer(rb"\.(?=[^\0])", blob[stop:])):
            if number >= limits.searches:
                self.issue("limit", "The search for lost blocks after the end was not finished.", stop + match.end())
                return
            block = _read_block(blob, stop + match.end(), len(blob))
            if block and block.sound and _readable(block.name):
                values, problem = decode_block(blob, block.data, block.end, block.count, layout, limits)
                if problem and problem["code"] == "limit":
                    return
                if values and not problem:
                    self.issue("blocks_after_end", "More blocks follow after damaged data; they were not read.",
                               block.offset, self.name(block.name)["value"])
                    return

    def look_for_lost_constants(self, blob, stop, layout):
        """A last block without its header still shows as a row of constants."""
        limits = replace(self.limits)
        for at in range(stop, min(stop + _END_WINDOW, len(blob))):
            row, _ = decode_block(blob, at, len(blob), _END_ROW, layout, limits)
            if len(row) == _END_ROW and sum(constant["tag"] in "au" for constant in row) >= 2:
                self.issue("constants_after_end", "Constants without a block follow the last block.", at)
                return

    # Output

    @staticmethod
    def name(raw):
        return text_value(raw)

    def add_block(self, block, constants, problem, complete=True):
        name = self.name(block.name)
        entry = {"name": name["value"]}
        if "utf8_hex" in name:
            entry["name_utf8_hex"] = name["utf8_hex"]
        entry.update(offset=block.offset, size=block.size, count=block.count, decoded=len(constants),
                     complete=complete and not problem, constants=constants)
        self.result["blocks"].append(entry)
        totals = self.result["totals"]
        totals["blocks"] += 1
        totals["declared"] += block.count
        totals["decoded"] += len(constants)
        if problem:
            self.issue(problem["code"], problem["message"], problem["offset"], name["value"])
        damaged = [constant for constant in constants if "warnings" in constant]
        if damaged:
            self.issue("invalid_text", f"{len(damaged)} constants hold text that is not valid UTF-8.",
                       damaged[0]["offset"], name["value"])

    def describe(self, offset, size, blob):
        section = self.image.section_at(offset)
        rva = section.rva + offset - section.offset
        self.result["blob"] = {
            "section": section.name, "file_offset": offset, "rva": rva, "va": hex(self.image.image_base + rva),
            "size": size, "sha256": hashlib.sha256(blob[:size]).hexdigest(),
        }


def analyze(data, name="", limits=None):
    """Analyze the bytes of a file. The result can be written with to_json."""
    return _Analysis(bytes(data), name, limits or Limits()).run()
