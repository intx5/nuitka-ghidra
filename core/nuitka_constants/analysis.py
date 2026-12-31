"""Find the constants in a program, decide how to read them, and say why."""

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, replace

from .decoder import LAYOUTS, Limits, decode_block, text_value
from .pe import MACHINE_X64, PE, RT_RCDATA, NotPE

SCHEMA_VERSION = 2

_FIRST_BLOCK = b".bytecode\0"
_MAX_NAME = 4096
_MAX_CANDIDATES = 64
_END_WINDOW, _END_ROW = 256, 8
_CONSTANTS_RESOURCE, _ONEFILE_RESOURCE = 3, 27
_ONEFILE_MARKER = "NUITKA_ONEFILE_PARENT"
_PROGRAM_MARKERS = (b"nuitka_module_loader", b"compiled_function", b"__nuitka_binary_dir")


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


def _readable(name):
    try:
        return bool(name) and name.decode("utf-8").isprintable()
    except UnicodeDecodeError:
        return False


def _names_in(data, names):
    """Which of the names are complete C strings somewhere in the data."""
    missing = set(names) - {b""}
    for match in re.finditer(rb"[^\0]+", data):
        if match.end() - match.start() <= _MAX_NAME and match.group() in missing:
            missing.discard(match.group())
            if not missing:
                break
    return set(names) - missing


class _Analysis:
    def __init__(self, data, name, limits):
        self.data, self.limits = data, limits
        self.issues, self.evidence = [], []
        self.result = {
            "schema_version": SCHEMA_VERSION,
            "status": None,
            "message": "",
            "file": {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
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
            self.pe = PE(self.data)
        except NotPE as error:
            return self.finish("NOT_PE", f"Not a PE file: {error}.")
        found = self.with_header() or self.without_header()
        if not found:
            return self.no_blob()
        if self.pe.machine != MACHINE_X64 or not self.pe.is_64:
            return self.finish("UNSUPPORTED", "Nuitka constants found, but only x86-64 programs are supported.")
        return self.decode(*found)

    # Finding the blob

    def with_header(self):
        """Up to 4.0: resource 3 holds a checksum, a size and the blocks."""
        place = self.pe.resource(RT_RCDATA, _CONSTANTS_RESOURCE)
        if not place:
            return None
        offset, declared = place
        section = self.pe.section_at(offset)
        blob = self.data[offset:min(offset + declared, section.offset + section.size)]
        if len(blob) < 8:
            return None
        crc, size = struct.unpack_from("<II", blob)
        valid = 0 < size <= len(blob) - 8 and zlib.crc32(blob[8:8 + size]) == crc
        end = 8 + size if valid else len(blob)
        blocks, stop = _walk(blob, 8, end, self.limits.blocks)
        if not blocks and not blob.startswith(_FIRST_BLOCK, 8):
            return None
        self.prove("container", True, "blob with checksum header in resource RCDATA 3, as in Nuitka up to 4.0")
        self.prove("crc32", valid, f"stored {crc:08x} over {size} bytes")
        if not valid:
            self.issue("crc_mismatch", "The checksum is wrong, so any value may be damaged.", 0)
        if len(blob) < declared:
            self.issue("truncated", f"Only {len(blob)} of {declared} bytes are in the file.", len(blob))
        return offset, blob[:end], blocks, stop, valid

    def without_header(self):
        """Since 4.1: only the blocks, inside a data section."""
        found, at = [], -1
        for _ in range(_MAX_CANDIDATES):
            at = self.data.find(_FIRST_BLOCK, at + 1)
            if at < 0:
                break
            section = self.pe.section_at(at)
            if not section:
                continue
            blob = self.data[at:section.offset + section.size]
            blocks, stop = _walk(blob, 0, len(blob), self.limits.blocks)
            if blocks:
                found.append((at, blob, blocks, stop, None))
                at += stop - 1
        if not found:
            return None
        self.prove("container", True, "blocks without header in a section, as in Nuitka since 4.1")
        if len(found) > 1:
            places = ", ".join(hex(item[0]) for item in found)
            self.issue("several_blobs", f"More than one constants blob, at file offsets {places}; the largest is shown.")
        return max(found, key=lambda item: item[3])

    def no_blob(self):
        payload = self.pe.resource(RT_RCDATA, _ONEFILE_RESOURCE)
        marker = _ONEFILE_MARKER
        if (payload and self.data[payload[0]:payload[0] + 3] in (b"KAX", b"KAY")) or any(
                marker.encode(encoding) in self.data for encoding in ("ascii", "utf-16-le")):
            return self.finish("ONEFILE", "This is a Nuitka onefile program. Extract its content first, with "
                                          "python -m nuitka_constants.onefile, and analyze the program inside.")
        if sum(marker in self.data for marker in _PROGRAM_MARKERS) >= 2:
            return self.finish("NUITKA_NO_CONSTANTS", "Looks like a Nuitka program, but no readable constants were found.")
        return self.finish("NOT_NUITKA", "No sign of Nuitka in this file.")

    # Reading the blob

    def decode(self, offset, blob, blocks, stop, checksum):
        headerless = checksum is None
        outside = _names_in(self.data[:offset] + self.data[offset + stop:], [b.name for b in blocks]) if headerless else ()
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
                _readable(broken.name) and broken.name in _names_in(self.data, [broken.name])):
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
        section = self.pe.section_at(offset)
        rva = section.rva + offset - section.offset
        self.result["blob"] = {
            "section": section.name, "file_offset": offset, "rva": rva, "va": hex(self.pe.image_base + rva),
            "size": size, "sha256": hashlib.sha256(blob[:size]).hexdigest(),
        }


def analyze(data, name="", limits=None):
    """Analyze the bytes of a file. The result can be written with to_json."""
    return _Analysis(bytes(data), name, limits or Limits()).run()
