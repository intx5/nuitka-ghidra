"""Unpack a Nuitka onefile program: python -m nuitka_constants.onefile FILE -o NEW_FOLDER

The program is only read, never run. The input may be hostile. Every read is checked and
nothing is guessed: the first thing that is not understood stops the work, and the files
before it are kept. FORMAT.md describes the format.
"""

import argparse
import hashlib
import os
import re
import struct
import sys
import unicodedata
import zlib
from dataclasses import dataclass

from .pe import PE, RT_RCDATA, NotPE

_RESOURCE = 27
_MARKER = b"NUITKA_ONEFILE_PARENT"
_ZSTD = b"\x28\xb5\x2f\xfd"
_DAMAGED = ".damaged"  # added to the name of a file that is not complete or has a wrong checksum

# Two 64-bit sizes in a row, the first one below 2**24 and not 0, the second one below 2**40
_SIZES = re.compile(rb"(?s)\0(?<!\0{4})(?=\0{4}.{5}\0{3})")
_NAME = re.compile(rb"(?s)((?:(?!\0\0)..)*)\0\0")
_LINK, _LAST, _KNOWN_FLAGS = 2, 4, 7

# One zstd block has at least 4 bytes and gives at most 128 KB, so a piece gives at most 8 MB.
_PACKED_PIECE, _PIECE = 256, 65536

_FORBIDDEN = re.compile(r'[/:*?"<>|]')
_RESERVED = re.compile(r"(?i)(con|prn|aux|nul|(com|lpt)[0-9\u00b9\u00b2\u00b3]|conin\$|conout\$)\s*(\.|$)")
_MAX_PART = 240  # bytes; most file systems allow 255


@dataclass
class Limits:
    """Upper bounds for one program."""

    file_size: int = 1024 * 1024 * 1024
    files: int = 20_000
    name: int = 1024  # characters
    depth: int = 32  # folders in each other
    unpacked_file: int = 1024 * 1024 * 1024
    unpacked: int = 2 * 1024 * 1024 * 1024  # all files together
    window: int = 27  # zstd may use 2**27 bytes of memory, as much as Nuitka's highest level needs
    searches: int = 2_000_000  # places to look at, or 32 bytes of a table


class _Stop(Exception):
    def __init__(self, code, message, offset=None):
        super().__init__(message)
        self.code, self.message, self.offset = code, message, offset


@dataclass
class _Payload:
    layout: str
    start: int
    body: int  # where the files start
    end: int  # of the body in 4.4, of the resource in 2.8
    compressed: bool
    checksums: bool = False
    entries: tuple = ()
    problem: int = None  # where the table cannot be read any more


# Finding the payload

def _total_size_fits(data, start, end):
    """After the payload come zero bytes up to a multiple of 8, then its size with them."""
    size = -(-(end - start) // 8) * 8
    return data[end:start + size + 8] == bytes(start + size - end) + struct.pack("<Q", size)


def _read_table(data, at, end, checksums, limits):
    """The files in the table, and where it cannot be read (None if it ends where it should)."""
    entries, head = [], 16 if checksums else 12
    while len(entries) <= limits.files:  # one more, so that the limit is noticed later
        if at + head > end:
            return entries, at
        flags, = struct.unpack_from("<I", data, at)
        size, = struct.unpack_from("<Q", data, at + head - 8)
        name = _NAME.match(data, at + head, min(end, at + head + 2 * limits.name + 2))
        if flags & ~_KNOWN_FLAGS or flags & _LINK or size >> 40 or not name or not name.group(1):
            return entries, at
        entries.append((name.group(1), size, struct.unpack_from("<I", data, at + 4)[0] if checksums else None))
        at = name.end()
        if flags & _LAST:
            return entries, None if at == end else at
    return entries, at


def _payload_44(data, start, limits):
    """The payload at `start`, how many bytes were looked at, and if everything about it fits."""
    table, body = struct.unpack_from("<QQ", data, start)
    end = start + 16 + table
    if end > len(data):
        return None, 0, False
    readings = [_read_table(data, start + 16, end, checksums, limits) for checksums in (False, True)]
    work = sum((end if problem is None else problem) - start for _, problem in readings)
    fits = [number for number, (_, problem) in enumerate(readings) if problem is None]
    total = _total_size_fits(data, end - table - 16, end + body)
    if not fits and total and len(readings[0][0]) != len(readings[1][0]):
        fits = [int(len(readings[1][0]) > len(readings[0][0]))]
    if len(fits) != 1:
        return None, work, False
    entries, problem = readings[fits[0]]
    raw = sum(size for _, size, _ in entries) == body if problem is None else data[end:end + 4] != _ZSTD
    payload = _Payload("4.4", start, end, end + body, not raw, bool(fits[0]), tuple(entries), problem)
    return payload, work, total and problem is None


def _payload_28(data, pe):
    place = pe.resource(RT_RCDATA, _RESOURCE)
    if not place or data[place[0]:place[0] + 3] not in (b"KAX", b"KAY"):
        return None
    start, size = place
    section = pe.section_at(start)
    end = min(start + size, section.offset + section.size)
    return _Payload("2.8", start, start + 3, end, data[start + 2:start + 3] == b"Y")


def _find_payload(data, pe, limits):
    first = _payload_28(data, pe)
    certain, others = [first] if first else [], []
    at = work = 0
    while True:
        match = _SIZES.search(data, at)
        if not match:
            break
        at, start = match.end(), match.start() - 3
        if first and first.start <= start < first.end:
            at = first.end + 3
            continue
        if start < 0:
            continue
        payload, size, sure = _payload_44(data, start, limits)
        work += 1 + size // 32
        if work > limits.searches:
            raise _Stop("limit", "The search for the payload takes too long.", start)
        if payload:
            (certain if sure else others).append(payload)
            at = payload.end + 3 if sure else at
    found = certain or others
    if len(found) > 1:
        places = ", ".join(hex(payload.start) for payload in found[:8])
        raise _Stop("several_payloads", f"More than one payload, at file offsets {places}; it is not clear which one "
                                        "is used.")
    return found[0] if found else None


# Reading it

def _decompressor(window):
    """An object with decompress, eof and unused_data, and the errors that it raises."""
    try:
        from compression import zstd
        return zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: window}), zstd.ZstdError
    except ImportError:
        pass
    try:
        import zstandard
        found = zstandard.ZstdDecompressor(max_window_size=1 << window).decompressobj()
        if hasattr(found, "eof"):
            return found, zstandard.ZstdError
    except ImportError:
        pass
    raise _Stop("no_zstd", 'The files are compressed with zstd. Use Python 3.14 or newer, or install the package '
                           '"zstandard": python -m pip install --upgrade zstandard')


class _Stream:
    """The files one after the other, decompressed in small pieces."""

    def __init__(self, data, payload, limits):
        self.data, self.at, self.end = data, payload.body, min(payload.end, len(data))
        self.ready, self.position, self.problem, self.zstd = bytearray(), 0, None, None
        if payload.compressed:
            if data[self.at:self.at + 4] != _ZSTD:
                raise _Stop("unknown_compression", "This is not one zstd stream. The payload is damaged or was packed "
                                                   "in another way, such as --onefile-as-archive.", self.at)
            self.zstd, self.error = _decompressor(limits.window)

    def fill(self):
        """Get more bytes ready. False at the end or at a problem, which is then set."""
        if self.problem or self.zstd and self.zstd.eof:
            return False
        if self.at >= self.end:
            self.problem = "The data is cut short." if self.zstd else None
            return False
        piece = self.data[self.at:min(self.at + (_PACKED_PIECE if self.zstd else _PIECE), self.end)]
        if self.zstd:
            try:
                unpacked = self.zstd.decompress(piece)
            except self.error as error:
                self.problem = f"The compressed data is damaged or needs too much memory: {error}."
                return False
            self.at += len(piece) - len(self.zstd.unused_data if self.zstd.eof else b"")
            piece = unpacked
        else:
            self.at += len(piece)
        self.ready += piece
        return True

    def peek(self, size):
        while len(self.ready) < size and self.fill():
            pass
        return bytes(self.ready[:size])

    def take(self, size):
        result = self.peek(size)
        del self.ready[:size]
        self.position += len(result)
        return result

    def stop(self, code="truncated", message=None):
        message = message or self.problem or "The data ends too early."
        return _Stop(code, f"{message} This is byte {self.position} of the unpacked data.", self.at)


def _is_program(data, at):
    if data[at:at + 2] != b"MZ" or len(data) < at + 0x40:
        return False
    header = at + struct.unpack_from("<I", data, at + 0x3C)[0]
    return data[header:header + 4] == b"PE\0\0"


def _files_28(stream, payload, limits):
    """Name, size and checksum of each file. The caller takes the content from the stream in between."""
    first = True
    while True:
        ahead = stream.peek(2 * limits.name + 2)
        name = _NAME.match(ahead)
        if not name and len(ahead) > 2 * limits.name:
            raise stream.stop("bad_name", "The name of the next file has no end.")
        if not name:
            raise stream.stop()
        stream.take(name.end())
        if not name.group(1):
            return
        if first:
            # Nothing says if there are checksums, but the program itself is always the first file.
            ahead = stream.peek(8192)
            fits = [_is_program(ahead, 8), _is_program(ahead, 12)]
            if sum(fits) != 1:
                raise stream.stop("unclear_layout", "The first file is not a program, so the layout is not clear.")
            payload.checksums, first = fits[1], False
        header = stream.take(12 if payload.checksums else 8)
        if len(header) < 8 + 4 * payload.checksums:
            raise stream.stop()
        yield (name.group(1), struct.unpack_from("<Q", header)[0],
               struct.unpack_from("<I", header, 8)[0] if payload.checksums else None)


def _files_44(payload):
    yield from payload.entries
    if payload.problem is not None:
        raise _Stop("bad_table", "The table of files is damaged here. Its other files are missing.", payload.problem)


# Writing the files

class _Folder:
    """A new folder. Only names that are safe on every system can be created, and only inside it."""

    def __init__(self, path, limits):
        self.path, self.limits = os.fspath(path), limits
        self.files, self.folders = set(), {}

    def check(self):
        path = self.path.rstrip(os.sep + (os.altsep or "")) or self.path
        if os.path.islink(path):
            raise _Stop("output", "The output folder is a symbolic link.")
        if os.path.lexists(path) and (not os.path.isdir(path) or os.listdir(path)):
            raise _Stop("output", "The output folder must be new or empty.")

    @staticmethod
    def keys(name):
        """The name and its folders, from the outside in. Equal if a file system may see them as equal."""
        parts = unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold()).split("\\")
        return ["\\".join(parts[:number]) for number in range(1, len(parts) + 1)]

    def refuse(self, name):
        """Why this name cannot be used, or None."""
        parts = name.split("\\")
        if len(parts) > self.limits.depth:
            return "it has too many folders"
        if not name.isprintable():
            return "it has characters that cannot be shown"
        if _FORBIDDEN.search(name):
            return "it has a character that Windows does not allow"
        for part in parts:
            if not part or part[-1] in ". ":
                return "a part of it is empty or ends with a dot or a space"
            if _RESERVED.match(part):
                return "Windows reserves it for a device"
            if len(part.encode("utf-8")) > _MAX_PART:
                return "a part of it is too long"
            if part.lower().endswith(_DAMAGED):
                return f"{_DAMAGED} marks damaged files here"
        *folders, key = self.keys(name)
        if key in self.files or key in self.folders or self.files.intersection(folders):
            return "another file or folder has it"
        return None

    def create(self, name):
        """Open a new file. Returns it and its final path."""
        if not self.folders:
            os.makedirs(self.path, exist_ok=True)
            self.check()
            self.folders[""] = self.path
        path = self.path
        keys = self.keys(name)
        *folders, last = name.split("\\")
        for key, part in zip(keys, folders):
            if key not in self.folders:
                self.folders[key] = os.path.join(path, part)
                os.mkdir(self.folders[key])
            path = self.folders[key]
        self.files.add(keys[-1])
        path = os.path.join(path, last)
        return open(path + _DAMAGED, "xb"), path


# All together

class _Unpacking:
    def __init__(self, data, output, limits):
        self.data, self.limits = data, limits
        self.folder = _Folder(output, limits)
        self.issues, self.files = [], []
        self.result = {"status": None, "message": "", "payload": None, "integrity": "UNCHECKED",
                       "files": self.files, "issues": self.issues}

    def finish(self, status, message):
        self.result["status"], self.result["message"] = status, message
        return self.result

    def issue(self, code, message, offset=None):
        self.issues.append({"code": code, "message": message, "offset": offset})

    def run(self):
        try:
            pe = PE(self.data)
        except NotPE as error:
            return self.finish("NOT_PE", f"Not a PE file: {error}.")
        try:
            self.folder.check()
            payload = _find_payload(self.data, pe, self.limits)
            if payload:
                self.unpack(payload)
        except _Stop as stop:
            self.issue(stop.code, stop.message, stop.offset)
        except OSError as error:
            self.issue("output", f"Writing failed: {error.strerror or type(error).__name__}.")
        else:
            if not payload and _MARKER in self.data:
                return self.finish("FAILED", "This looks like a Nuitka onefile program, but no payload in a known form "
                                             "was found.")
            if not payload:
                return self.finish("NOT_ONEFILE", "No Nuitka onefile payload in this file.")
        if not self.files:
            return self.finish("FAILED", "Nothing was extracted; see issues.")
        count = sum(file["written"] and file["complete"] for file in self.files)
        if self.issues:
            return self.finish("PARTIAL", f"{count} files were extracted, but some are missing or may be damaged; "
                                          "see issues.")
        if payload.checksums:
            self.result["integrity"] = "CHECKED"
            return self.finish("OK", f"All {count} files were extracted, and their checksums are right.")
        return self.finish("OK", f"All {count} files were extracted. The program has no checksums for them, "
                                 "so a changed byte may not be noticed.")

    def unpack(self, payload):
        self.result["payload"] = {"layout": payload.layout, "file_offset": payload.start,
                                  "compressed": payload.compressed}
        stream = _Stream(self.data, payload, self.limits)
        total = 0
        files = _files_28(stream, payload, self.limits) if payload.layout == "2.8" else _files_44(payload)
        for name, size, crc in files:
            total += size
            if len(self.files) >= self.limits.files:
                raise stream.stop("limit", "There are too many files.")
            if size > self.limits.unpacked_file or total > self.limits.unpacked:
                raise stream.stop("limit", f"The next file has {size} bytes, which is over the limit.")
            try:
                name = name.decode("utf-16-le")
            except UnicodeDecodeError:
                raise stream.stop("bad_name", "The name of the next file is not valid text.") from None
            self.extract(stream, name, size, crc)
        self.check_end(stream, payload)

    def extract(self, stream, name, size, crc):
        if size and not stream.peek(1):
            raise stream.stop()
        entry = {"name": name, "size": size, "sha256": None, "written": False, "complete": False}
        reason = self.folder.refuse(name)
        target, path = (None, None) if reason else self.folder.create(name)
        self.files.append(entry)
        if reason:
            self.issue("unsafe_name", f"The file {ascii(name)} was not written, because of its name: {reason}.",
                       stream.at)
        entry["written"] = not reason
        digest, actual, left = hashlib.sha256(), 0, size
        try:
            while left:
                piece = stream.take(min(left, _PIECE))
                if not piece:
                    raise stream.stop()
                if target:
                    target.write(piece)
                digest.update(piece)
                actual = zlib.crc32(piece, actual)
                left -= len(piece)
        finally:
            if target:
                target.close()
        entry["sha256"] = digest.hexdigest()
        if crc is not None and crc != (actual or 1):  # Nuitka stores 1 for a checksum of 0
            self.issue("crc_mismatch", f"The checksum of {ascii(name)} is wrong.", stream.at)
            return
        entry["complete"] = True
        if path:
            os.rename(path + _DAMAGED, path)

    def check_end(self, stream, payload):
        more = bool(stream.zstd and stream.peek(1))
        if stream.problem:
            raise stream.stop()
        end = stream.at - len(stream.ready)
        # In 2.8 the resource ends with the total size, in 4.4 the end of the files is known.
        left = payload.end - end - (-(end - payload.start) % 8 + 8 if payload.layout == "2.8" else 0)
        if more or left > 0:
            self.issue("extra_data", "More data follows after the last file. Sizes or names may be wrong.", stream.at)
        elif left or not _total_size_fits(self.data, payload.start, end):
            self.issue("bad_total_size", "The size after the payload is wrong, so the program was changed or cut.", end)


def unpack(data, output, limits=None):
    """Write the files inside a onefile program to a new folder. Returns what was done as plain data."""
    return _Unpacking(data, output, limits or Limits()).run()


def unpack_file(path, output, limits=None):
    limits = limits or Limits()
    with open(path, "rb") as file:
        data = file.read(limits.file_size + 1)
    if len(data) > limits.file_size:
        return _Unpacking(b"", output, limits).finish("TOO_LARGE", f"The file is larger than {limits.file_size} bytes.")
    return unpack(data, output, limits)


def main():
    parser = argparse.ArgumentParser(
        prog="nuitka_constants.onefile",
        description="Extract the files inside a Nuitka onefile program. Nothing is run.",
        epilog="Exit code: 0 all extracted, 2 extracted with problems, 1 nothing extracted.")
    parser.add_argument("file")
    parser.add_argument("-o", "--output", required=True, help="a new or empty folder")
    options = parser.parse_args()
    try:
        result = unpack_file(options.file, options.output, Limits())
    except OSError as error:
        print(f"The file cannot be read: {error.strerror}.", file=sys.stderr)
        return 1
    # The names come from the program, so they are shown as escaped text.
    for file in result["files"]:
        state = "" if file["complete"] and file["written"] else "  NOT WRITTEN" if not file["written"] else "  DAMAGED"
        print(f"{file['size']:>12}  {ascii(file['name'])}{state}")
    for issue in result["issues"]:
        place = "" if issue["offset"] is None else f" (file offset {issue['offset']:#x})"
        print(f"{issue['code']}: {issue['message']}{place}", file=sys.stderr)
    print(f"{result['status']}: {result['message']}", file=sys.stderr)
    return {"OK": 0, "PARTIAL": 2}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
