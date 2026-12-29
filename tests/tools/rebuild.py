"""Check decoded constants against the bytes they came from.

Every value is encoded again and must give exactly the bytes in the blob. This is
written apart from the decoder, so a value that was read wrongly does not fit.
"""

import re
import struct

_ATTRIBUTE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*$")
_TYPES = ("NoneType", "ellipsis", "NotImplementedType", "function", "generator", "builtin_function_or_method",
          "code", "module", "version_info", "GenericAlias", "UnionType")
_SPECIAL_FLOATS = ("0000000000000000", "8000000000000000", "7ff8000000000000", "fff8000000000000",
                   "7ff0000000000000", "fff0000000000000")
_FUTURES = ("division", "unicode_literals", "print_function", "absolute_import", "generator_stop",
            "annotations", "barry_as_bdfl")


class Mismatch(Exception):
    pass


def number(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


class Checker:
    def __init__(self, blob, layout):
        self.blob, self.layout, self.at = blob, layout, 0

    def expect(self, *choices):
        for raw in choices:
            if self.blob.startswith(raw, self.at):
                self.at += len(raw)
                return
        raise Mismatch(f"at {self.at}: {self.blob[self.at:self.at + 20]!r} is not {choices[0][:40]!r}")

    def many(self, values):
        previous = None
        for value in values:
            if self.blob[self.at:self.at + 1] == b"p" and value == previous:
                self.at += 1
            else:
                self.value(value)
            previous = value

    def value(self, v):
        kind = v["type"]
        if kind == "none":
            self.expect(b"n")
        elif kind == "bool":
            self.expect(b"t" if v["value"] else b"F")
        elif kind == "int":
            n = int(v["value"], 16 if "0x" in v["value"] else 10)
            if abs(n) < 2**31 - 1:
                self.expect((b"q" if n < 0 else b"l") + number(abs(n)))
            else:
                parts, rest = [], abs(n)
                while rest:
                    parts.insert(0, number(rest & 0x7FFFFFFF))
                    rest >>= 31
                self.expect((b"G" if n < 0 else b"g") + number(len(parts)) + b"".join(parts))
        elif kind == "float":
            plain = b"f" + bytes.fromhex(v["bits"])[::-1]
            if v["bits"] in _SPECIAL_FLOATS:
                self.expect(b"Z" + bytes([_SPECIAL_FLOATS.index(v["bits"])]), plain)
            else:
                self.expect(plain)
        elif kind == "complex":
            if self.blob[self.at:self.at + 1] == b"J":
                self.at += 1
                self.many([v["real"], v["imag"]])
            else:
                self.expect(b"j" + bytes.fromhex(v["real"]["bits"])[::-1] + bytes.fromhex(v["imag"]["bits"])[::-1])
        elif kind == "str":
            self.text(bytes.fromhex(v["utf8_hex"]) if "utf8_hex" in v else v["value"].encode())
        elif kind == "bytes":
            raw = bytes.fromhex(v["hex"])
            choices = [b"b" + number(len(raw)) + raw]
            if b"\0" not in raw:
                choices.append(b"c" + raw + b"\0")
            if len(raw) == 1:
                choices.append(b"d" + raw)
            self.expect(*choices)
        elif kind == "bytearray":
            raw = bytes.fromhex(v["hex"])
            self.expect(b"B" + number(len(raw)) + raw)
        elif kind in ("tuple", "list", "set", "frozenset"):
            self.expect({"tuple": b"T", "list": b"L", "set": b"S", "frozenset": b"P"}[kind] + number(len(v["items"])))
            self.many(v["items"])
        elif kind == "dict":
            items = v["items"]
            if self.layout == "2.8":
                self.expect(b"D" + number(len(items)))
            elif not items:
                self.expect(b"U")
            else:
                text = all(key["type"] == "str" for key, _ in items)
                self.expect(*[tag + number(len(items) - 1) for tag in ((b"N", b"D") if text else (b"D",))])
            self.many([key for key, _ in items])
            self.many([value for _, value in items])
        elif kind in ("slice", "range"):
            self.expect(b":" if kind == "slice" else b";")
            self.many([v["start"], v["stop"], v["step"]])
        elif kind in ("builtin", "exception"):
            self.expect((b"O" if kind == "builtin" else b"E") + v["name"].encode() + b"\0")
        elif kind == "builtin_type":
            self.expect(b"M" + bytes([_TYPES.index(v["name"])]))
        elif kind == "special":
            self.expect(b"Q" + bytes([("Ellipsis", "NotImplemented", "sys.version_info").index(v["name"])]))
        elif kind == "generic_alias":
            self.expect(b"A")
            self.many([v["origin"], v["args"]])
        elif kind == "union":
            self.expect(b"H")
            self.many([v["args"]])
        elif kind == "blob":
            self.expect(b"X" + number(v["size"]))
            if self.at != v["data_offset"]:
                raise Mismatch("wrong place of blob data")
            self.at += v["size"]
        elif kind == "code":
            self.code(v)
        else:
            raise Mismatch(f"unknown type {kind}")

    def text(self, raw):
        choices = [b"v" + number(len(raw)) + raw]
        if b"\0" not in raw:
            choices += [b"u" + raw + b"\0", b"a" + raw + b"\0"]
        if len(raw) == 1:
            choices.append(b"w" + raw)
        if not raw:
            choices.append(b"s")
        self.expect(*choices)

    def names(self, names):
        self.expect(b"T" + number(len(names)))
        self.many([{"type": "str", "value": name} for name in names])

    def code(self, v):
        kind = v["kind"]
        prefix = v["qualname"][: -len(v["name"]) - 1] if v["qualname"] != v["name"] else None
        if prefix is not None and v["qualname"] != f"{prefix}.{v['name']}":
            raise Mismatch("qualified name does not end with the name")
        flags = (prefix is not None) | bool(v["freevars"]) << 1 | bool(v["kwonly"]) << 2 | bool(v["posonly"]) << 3
        flags |= ("normal", "generator", "coroutine", "async_generator").index(v["execution"]) << 4
        for bit, key in ((6, "optimized"), (7, "newlocals"), (8, "varargs"), (9, "varkw"), (17, "nofree")):
            flags |= v[key] << bit
        for name in v["futures"]:
            flags |= 0x400 << _FUTURES.index(name)
        self.expect({"function": b"C", "module": b"K", "class": b"W", "genexpr": b"Y"}[kind] + number(flags))
        if kind == "module":
            return
        if kind != "genexpr":
            self.text(v["name"].encode())
        self.expect(number(v["line"] - 1))
        self.names(v["varnames"])
        if kind == "function":
            self.expect(number(v["argcount"]))
        if prefix is not None:
            self.text(prefix.encode())
        if v["freevars"]:
            self.names(v["freevars"])
        for key in ("kwonly", "posonly"):
            if v[key]:
                self.expect(number(v[key] - 1))


def check(result, data):
    """Raise Mismatch unless all decoded constants are exactly what the file holds."""
    start = result["blob"]["file_offset"]
    checker = Checker(data[start:start + result["blob"]["size"]], result["version"]["layout"])
    for block in result["blocks"]:
        if not block["complete"]:
            checker.blob = data[start:]
        previous = None
        for constant in block["constants"]:
            checker.at = constant["offset"]
            if constant["tag"] == "p":
                if constant["value"] != previous:
                    raise Mismatch("repeated constant differs from the one before")
                checker.expect(b"p")
            else:
                checker.value(constant["value"])
            if checker.at != constant["offset"] + constant["size"]:
                raise Mismatch(f"wrong size of constant {constant['index']}")
            previous = constant["value"]
        if block["complete"]:
            head = struct.pack("<IH", block["size"], block["count"])
            name = bytes.fromhex(block["name_utf8_hex"]) if "name_utf8_hex" in block else block["name"].encode()
            checker.at = block["offset"]
            checker.expect(name + b"\0" + head)
            checker.at = block["offset"] + len(name) + 5 + block["size"] - 1
            checker.expect(b".")
            if block["constants"] and block["constants"][-1]["offset"] + block["constants"][-1]["size"] != checker.at - 1:
                raise Mismatch("block has bytes that belong to no constant")
