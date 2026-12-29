"""Decode the constants of one block into JSON-ready values.

The input may be hostile. Every read is checked, nothing is guessed: the first thing
that is not understood stops the block, and the constants before it are kept.
FORMAT.md describes the format.
"""

import hashlib
import math
import struct
from dataclasses import dataclass

LAYOUTS = ("2.8", "4.4")

_SMALL_INT_LIMIT = 2**31 - 1
_DECIMAL_BITS = 1024
_NO_PREVIOUS = object()

_FLOATS = tuple(
    bytes.fromhex(bits)
    for bits in ("0000000000000000", "8000000000000000", "7ff8000000000000",
                 "fff8000000000000", "7ff0000000000000", "fff0000000000000")
)
_BUILTIN_TYPES = (
    "NoneType", "ellipsis", "NotImplementedType", "function", "generator",
    "builtin_function_or_method", "code", "module", "version_info", "GenericAlias", "UnionType",
)
_SPECIALS = ("Ellipsis", "NotImplemented", "sys.version_info")
_EXECUTION = ("normal", "generator", "coroutine", "async_generator")
_FUTURES = ("division", "unicode_literals", "print_function", "absolute_import",
            "generator_stop", "annotations", "barry_as_bdfl")

_QUALNAME, _FREEVARS, _KWONLY, _POSONLY = 1, 2, 4, 8
_CODE_FLAGS_END = 0x40000


@dataclass
class Limits:
    """Upper bounds for one file. The counters are shared by all of its blocks."""

    depth: int = 64
    constants: int = 2_000_000
    integer_parts: int = 100_000  # of 31 bits
    output: int = 256 * 1024 * 1024
    blocks: int = 100_000
    searches: int = 2_000_000  # places to look for blocks after the end
    file_size: int = 1024 * 1024 * 1024


class DecodeError(Exception):
    def __init__(self, code, offset, message):
        super().__init__(message)
        self.code, self.offset, self.message = code, offset, message

    def as_dict(self):
        return {"code": self.code, "offset": self.offset, "message": self.message}


def text_value(raw):
    """Text as JSON. Bytes are added when the text alone would lose information."""
    try:
        return {"type": "str", "value": raw.decode("utf-8")}
    except UnicodeDecodeError:
        pass
    value = {"type": "str", "value": raw.decode("utf-8", "replace"), "utf8_hex": raw.hex(), "lossy": True}
    try:
        raw.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        value["invalid"] = True
    return value


def _float(raw):
    """`raw` is big-endian."""
    number = struct.unpack(">d", raw)[0]
    text = repr(number)
    if math.isnan(number):
        text = "-nan" if raw[0] & 0x80 else "nan"
    return {"type": "float", "value": text, "bits": raw.hex()}


def _integer(number):
    text = str(number) if number.bit_length() <= _DECIMAL_BITS else hex(number)
    return {"type": "int", "value": text}


class _Decoder:
    def __init__(self, data, start, end, layout, limits):
        self.data, self.at, self.end = data, start, end
        self.limits = limits
        self.tags = _TAGS[layout]
        self.new_dicts = layout == "4.4"
        self.depth = 0
        self.warnings = []

    # Reading

    def take(self, size, what):
        if size > self.end - self.at:
            raise DecodeError("out_of_bounds", self.at, f"{what} does not fit in the block")
        start = self.at
        self.at += size
        return self.data[start:self.at]

    def varint(self, maximum=2**32 - 1):
        start, result, shift = self.at, 0, 0
        while True:
            byte = self.take(1, "number")[0]
            result |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                break
            if shift >= 70:
                raise DecodeError("bad_value", start, "number is too long")
        if byte == 0 and shift > 7:
            raise DecodeError("bad_value", start, "number has a needless last byte")
        if result > maximum:
            raise DecodeError("bad_value", start, f"number {result} is out of range")
        return result

    def length(self, extra=0):
        """A size or item count; every item needs at least one byte."""
        start = self.at
        result = self.varint(2**64 - 1) + extra
        if result > self.end - self.at:
            raise DecodeError("out_of_bounds", start, f"size {result} does not fit in the block")
        return result

    def zero_terminated(self):
        start = self.at
        stop = self.data.find(b"\0", start, self.end)
        if stop < 0:
            raise DecodeError("out_of_bounds", start, "text has no end")
        self.at = stop + 1
        return self.data[start:stop]

    def choice(self, names, what):
        index = self.take(1, what)[0]
        if index >= len(names):
            raise DecodeError("bad_value", self.at - 1, f"unknown {what} {index}")
        return names[index]

    # Values. Each handler returns the value and how much output it stands for.

    def value(self, previous):
        """Return (value, cost, tag)."""
        start = self.at
        tag = self.take(1, "tag")
        handler = self.tags.get(tag)
        if handler is None and tag != b"p":
            raise DecodeError("unknown_tag", start, f"unknown tag 0x{tag[0]:02x}")
        self.limits.constants -= 1
        if self.limits.constants < 0:
            raise DecodeError("limit", start, "too many constants")
        if tag == b"p":
            if previous is _NO_PREVIOUS:
                raise DecodeError("bad_value", start, "no previous constant to repeat")
            value, cost = previous
        else:
            self.depth += 1
            if self.depth > self.limits.depth:
                raise DecodeError("limit", start, "constants are nested too deeply")
            value, cost = handler(self)
            self.depth -= 1
        if cost > self.limits.output:
            raise DecodeError("limit", start, "output would be too large")
        return value, cost, tag

    def values(self, count):
        result, total, previous = [], 32, _NO_PREVIOUS
        for _ in range(count):
            value, cost, _ = self.value(previous)
            previous = value, cost
            result.append(value)
            total += cost
        return result, total

    def fields(self, kind, *names):
        values, cost = self.values(len(names))
        return {"type": kind, **dict(zip(names, values))}, cost

    def text(self, raw):
        value = text_value(raw)
        if "invalid" in value and not self.warnings:
            self.warnings.append("invalid_text")
        return value, 32 + 2 * len(raw)

    def one_character(self):
        first = self.take(1, "character")[0]
        return self.text(bytes([first]))

    def binary(self, kind, raw):
        return {"type": kind, "hex": raw.hex()}, 32 + 2 * len(raw)

    def sequence(self, kind):
        items, cost = self.values(self.length())
        return {"type": kind, "items": items}, cost

    def mapping(self, extra=0, text_keys=False):
        start = self.at
        count = self.length(extra)
        keys, key_cost = self.values(count)
        if text_keys and any(key["type"] != "str" for key in keys):
            raise DecodeError("bad_value", start, "dictionary must have text keys only")
        values, value_cost = self.values(count)
        return {"type": "dict", "items": [list(pair) for pair in zip(keys, values)]}, key_cost + value_cost

    def small_integer(self, sign):
        start = self.at
        number = self.varint(_SMALL_INT_LIMIT - 1)
        if sign < 0 and not number:
            raise DecodeError("bad_value", start, "zero is never stored as negative")
        return _integer(sign * number), 32

    def large_integer(self, sign):
        start = self.at
        count = self.length()
        if count > self.limits.integer_parts:
            raise DecodeError("limit", start, "integer is too large")
        parts = [self.varint(2**31 - 1) for _ in range(count)]
        # Joining bits keeps this linear; adding part by part would not be.
        number = int("0" + "".join(format(part, "031b") for part in parts), 2)
        if number < _SMALL_INT_LIMIT or not parts[0]:
            raise DecodeError("bad_value", start, "large integer is not in its normal form")
        return _integer(sign * number), 32 + 8 * len(parts)

    def number(self):
        return _float(self.take(8, "float")[::-1])

    def complex(self):
        return {"type": "complex", "real": self.number(), "imag": self.number()}, 64

    def special_complex(self):
        start = self.at
        value, cost = self.fields("complex", "real", "imag")
        if not value["real"]["type"] == value["imag"]["type"] == "float":
            raise DecodeError("bad_value", start, "complex number must have two floats")
        return value, cost

    def blob(self):
        size = self.length()
        offset = self.at
        digest = hashlib.sha256(self.take(size, "data")).hexdigest()
        return {"type": "blob", "size": size, "data_offset": offset, "sha256": digest}, 128

    def name(self, kind):
        start = self.at
        raw = self.zero_terminated()
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            name = ""
        if not name.isidentifier():
            raise DecodeError("bad_value", start, f"{kind} has no valid name")
        return {"type": kind, "name": name}, 64 + len(name)

    # Code objects

    def code_flags(self, allowed=_CODE_FLAGS_END - 1):
        start = self.at
        flags = self.varint()
        if flags & ~allowed:
            raise DecodeError("bad_value", start, f"unexpected code flags 0x{flags:x}")
        return flags

    def code_text(self):
        start = self.at
        value, cost, _ = self.value(_NO_PREVIOUS)
        if value["type"] != "str" or "lossy" in value:
            raise DecodeError("bad_value", start, "code object needs a text here")
        return value["value"], cost

    def code_names(self):
        start = self.at
        value, cost, _ = self.value(_NO_PREVIOUS)
        if value["type"] != "tuple" or any(i["type"] != "str" or "lossy" in i for i in value["items"]):
            raise DecodeError("bad_value", start, "code object needs a tuple of names here")
        return [item["value"] for item in value["items"]], cost

    def code(self, kind):
        shared = ~(_KWONLY | _POSONLY) & (_CODE_FLAGS_END - 1)
        flags = self.code_flags(
            {"function": _CODE_FLAGS_END - 1, "genexpr": shared}.get(kind, shared & ~_FREEVARS))
        if kind == "module" and flags & _QUALNAME:
            raise DecodeError("bad_value", self.at - 1, "module code object has a qualified name")
        name, line, varnames, argcount, prefix, freevars, kwonly, posonly, cost = (
            f"<{kind}>", 1, [], 0, None, [], 0, 0, 512)
        if kind in ("function", "class"):
            name, extra = self.code_text()
            cost += extra
        if kind != "module":
            line = self.varint() + 1
            varnames, extra = self.code_names()
            cost += extra
        if kind == "function":
            argcount = self.varint()
        elif kind == "genexpr":
            argcount = 1
        if flags & _QUALNAME:
            prefix, extra = self.code_text()
            cost += extra
        if flags & _FREEVARS:
            start = self.at
            freevars, extra = self.code_names()
            cost += extra
            if not freevars:
                raise DecodeError("bad_value", start, "code object has an empty list of free variables")
        if flags & _KWONLY:
            kwonly = self.varint() + 1
        if flags & _POSONLY:
            posonly = self.varint() + 1
        return {
            "type": "code", "kind": kind, "name": name,
            "qualname": name if prefix is None else f"{prefix}.{name}",
            "line": line, "varnames": varnames, "argcount": argcount, "freevars": freevars,
            "kwonly": kwonly, "posonly": posonly, "execution": _EXECUTION[flags >> 4 & 3],
            "optimized": bool(flags & 0x40), "newlocals": bool(flags & 0x80),
            "varargs": bool(flags & 0x100), "varkw": bool(flags & 0x200),
            "futures": [n for bit, n in enumerate(_FUTURES) if flags & 0x400 << bit],
            "nofree": bool(flags & 0x20000),
        }, cost


def _fixed(value):
    return lambda decoder: (value, 32)


_COMMON_TAGS = {
    b"n": _fixed({"type": "none"}),
    b"t": _fixed({"type": "bool", "value": True}),
    b"F": _fixed({"type": "bool", "value": False}),
    b"T": lambda d: d.sequence("tuple"),
    b"L": lambda d: d.sequence("list"),
    b"P": lambda d: d.sequence("frozenset"),
    b"S": lambda d: d.sequence("set"),
    b"l": lambda d: d.small_integer(1),
    b"q": lambda d: d.small_integer(-1),
    b"g": lambda d: d.large_integer(1),
    b"G": lambda d: d.large_integer(-1),
    b"f": lambda d: (d.number(), 32),
    b"Z": lambda d: (_float(d.choice(_FLOATS, "special float")), 32),
    b"j": _Decoder.complex,
    b"J": _Decoder.special_complex,
    b"s": lambda d: d.text(b""),
    b"w": _Decoder.one_character,
    b"a": lambda d: d.text(d.zero_terminated()),
    b"u": lambda d: d.text(d.zero_terminated()),
    b"v": lambda d: d.text(d.take(d.length(), "text")),
    b"c": lambda d: d.binary("bytes", d.zero_terminated()),
    b"b": lambda d: d.binary("bytes", d.take(d.length(), "bytes")),
    b"d": lambda d: d.binary("bytes", d.take(1, "byte")),
    b"B": lambda d: d.binary("bytearray", d.take(d.length(), "bytes")),
    b":": lambda d: d.fields("slice", "start", "stop", "step"),
    b";": lambda d: d.fields("range", "start", "stop", "step"),
    b"O": lambda d: d.name("builtin"),
    b"E": lambda d: d.name("exception"),
    b"M": lambda d: ({"type": "builtin_type", "name": d.choice(_BUILTIN_TYPES, "built-in type")}, 64),
    b"Q": lambda d: ({"type": "special", "name": d.choice(_SPECIALS, "special value")}, 64),
    b"A": lambda d: d.fields("generic_alias", "origin", "args"),
    b"H": lambda d: d.fields("union", "args"),
    b"X": _Decoder.blob,
}
_TAGS = {
    "2.8": {**_COMMON_TAGS, b"D": _Decoder.mapping},
    "4.4": {
        **_COMMON_TAGS,
        b"D": lambda d: d.mapping(1),
        b"N": lambda d: d.mapping(1, text_keys=True),
        b"U": lambda d: ({"type": "dict", "items": []}, 32),
        b"C": lambda d: d.code("function"),
        b"K": lambda d: d.code("module"),
        b"W": lambda d: d.code("class"),
        b"Y": lambda d: d.code("genexpr"),
    },
}


def decode_block(data, start, end, count, layout, limits):
    """Decode `count` constants from data[start:end], which must be used up exactly.

    Returns the constants and the problem that stopped the decoding, or None.
    """
    decoder = _Decoder(data, start, end, layout, limits)
    constants, previous = [], _NO_PREVIOUS
    try:
        for index in range(count):
            at = decoder.at
            if at == end or data[at] == 0x2E:
                raise DecodeError("count_mismatch", at, f"block ends after {index} of {count} constants")
            value, cost, tag = decoder.value(previous)
            limits.output -= cost
            previous = value, cost
            constant = {"index": index, "tag": tag.decode("ascii"), "offset": at,
                        "size": decoder.at - at, "value": value}
            if decoder.warnings:
                constant["warnings"], decoder.warnings = decoder.warnings, []
            constants.append(constant)
        if decoder.at != end:
            raise DecodeError("count_mismatch", decoder.at, f"data left after {count} constants")
    except DecodeError as error:
        return constants, error.as_dict()
    return constants, None
