"""Turn decoded constants into label names and comments. Knows nothing about Ghidra.

Everything here comes from the analyzed program and may be hostile. Labels are plain
ASCII. Comments show values as Python literals with all unusual characters escaped, and
no comment contains "{@", which starts a clickable annotation in Ghidra.
"""

import re

COMMENT_LIMIT = 1000
_LABEL_LIMIT = 40
_NAMESPACE_LIMIT = 90
_ESCAPES = {"\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def escape(text, backslash=True):
    """The text without line breaks, control and direction characters.

    The result is a Python literal. Without `backslash`, backslashes and quotes stay as they
    are, which is easier to read but not exact.
    """
    out = []
    for char in text:
        code = ord(char)
        if char in _ESCAPES and (backslash or char not in "\\'"):
            out.append(_ESCAPES[char])
        elif char.isprintable():
            out.append(char)
        elif code < 0x100:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return "".join(out)


def disarm(text):
    return text.replace("{@", "{\\x40")


class _Writer:
    """Collects text and stops early, so huge values cost nothing."""

    def __init__(self, limit):
        self.parts, self.left, self.cut = [], limit, False

    def plain(self, text):
        if self.left <= 0:
            self.cut = True
            return
        if len(text) > self.left:
            text, self.cut = text[: self.left], True
        self.parts.append(text)
        self.left -= len(text)

    def quoted(self, text, prefix=""):
        # Escaping only makes text longer, so more than `left` characters never fit.
        short = text[: max(self.left, 0) + 1]
        self.plain(f"{prefix}'{escape(short)}")
        if len(short) < len(text):
            self.cut = True
        self.plain("'")

    def binary(self, raw_hex):
        raw = bytes.fromhex(raw_hex[: 2 * (max(self.left, 0) + 1)])
        self.quoted_bytes(raw)
        self.cut |= 2 * len(raw) < len(raw_hex)

    def quoted_bytes(self, raw):
        shown = "".join(_ESCAPES.get(chr(b), chr(b)) if 32 <= b < 127 or b in (9, 10, 13) else f"\\x{b:02x}" for b in raw)
        self.plain(f"b'{shown}'")

    def items(self, values):
        for number, value in enumerate(values):
            if self.left <= 0:
                self.cut = True
                return
            if number:
                self.plain(", ")
            self.value(value)

    def value(self, v):
        kind = v["type"]
        if kind == "str":
            if "utf8_hex" in v:
                self.binary(v["utf8_hex"])
                self.plain(" (UTF-8)")
            else:
                self.quoted(v["value"])
        elif kind in ("int", "float"):
            self.plain(v["value"])
        elif kind == "none":
            self.plain("None")
        elif kind == "bool":
            self.plain(str(v["value"]))
        elif kind == "complex":
            self.plain(f"complex({v['real']['value']}, {v['imag']['value']})")
        elif kind == "bytes":
            self.binary(v["hex"])
        elif kind == "bytearray":
            self.plain("bytearray(")
            self.binary(v["hex"])
            self.plain(")")
        elif kind in ("tuple", "list", "set", "frozenset"):
            opening, closing = {"tuple": "()", "list": "[]", "set": "{}", "frozenset": ("frozenset({", "})")}[kind]
            if not v["items"] and kind in ("set", "frozenset"):
                self.plain(kind + "()")
                return
            self.plain(opening)
            self.items(v["items"])
            self.plain("," + closing if kind == "tuple" and len(v["items"]) == 1 else closing)
        elif kind == "dict":
            self.plain("{")
            for number, (key, value) in enumerate(v["items"]):
                if self.left <= 0:
                    self.cut = True
                    return
                self.plain(", " if number else "")
                self.value(key)
                self.plain(": ")
                self.value(value)
            self.plain("}")
        elif kind in ("slice", "range"):
            self.plain(kind + "(")
            self.items([v["start"], v["stop"], v["step"]])
            self.plain(")")
        elif kind in ("builtin", "exception", "special", "builtin_type"):
            self.plain(v["name"])
        elif kind == "generic_alias":
            self.value(v["origin"])
            self.plain("[")
            self.items(v["args"].get("items", [v["args"]]))
            self.plain("]")
        elif kind == "union":
            self.plain("Union[")
            self.items(v["args"].get("items", [v["args"]]))
            self.plain("]")
        elif kind == "blob":
            self.plain(f"<{v['size']} bytes of data, SHA-256 {v['sha256']}>")
        elif kind == "code":
            self.code(v)
        else:
            raise ValueError(f"unknown type {kind}")

    def code(self, v):
        self.plain(f"<{v['kind']} {escape(signature(v['qualname'], v)[:COMMENT_LIMIT])}, line {v['line']}>")


def signature(qualname, code):
    """The name with the parameters as Python shows them. Default values are not known."""
    if code is None or code["kind"] != "function" or code["argcount"] is None:
        return qualname
    names, count = code["varnames"], code["argcount"]
    parts = list(names[:count])
    if code["posonly"]:
        parts.insert(code["posonly"], "/")
    keywords = names[count:count + code["kwonly"]]
    stars = list(names[count + code["kwonly"]:][:code["varargs"] + code["varkw"]])
    if code["varargs"] and stars:
        parts.append("*" + stars.pop(0))
    elif keywords:
        parts.append("*")
    parts += keywords
    if code["varkw"] and stars:
        parts.append("**" + stars[0])
    return f"{qualname}({', '.join(parts)})"


def literal(value, limit=COMMENT_LIMIT):
    """The value as a Python literal, cut if it is too long."""
    writer = _Writer(limit)
    writer.value(value)
    text = "".join(writer.parts)
    return disarm(text + " … (cut, the full value is in the JSON output)" if writer.cut else text)


def comment(value, module, index, structure, integrity, status):
    where = escape(module[:200]) or "shared"
    text = (f"{literal(value)}\n[Nuitka {where} #{index}: {value['type']}, "
            f"structure {structure}, integrity {integrity}]")
    if status != "OK":
        text = f"{status} RESULT, may be damaged\n{text}"
    return disarm(text)


def comment_text(lines, note):
    """A comment for a function: one line per Python function, then what is known about it."""
    shown = [escape(line[:COMMENT_LIMIT]) for line in lines[:20]]
    if len(lines) > 20:
        shown[-1] = f"... and {len(lines) - 19} more"
    return disarm("\n".join([*shown, f"[Nuitka {escape(note[:COMMENT_LIMIT])}]"]))


def identifier(name):
    """A plain name for a Python name. Letters outside ASCII stay readable as their number."""
    text = name[1:-1] if name[:1] == "<" and name[-1:] == ">" else name
    text = "".join(c if c.isascii() and c.isalnum() else f"u{ord(c):04x}" if c.isalnum() else "_" for c in text[:_NAMESPACE_LIMIT])
    text = text[:_NAMESPACE_LIMIT]
    return "_" + text if text[:1].isdigit() else text or "unnamed"


def _plain(text, limit):
    return re.sub(r"[^A-Za-z0-9]+", "_", text[:200]).strip("_")[:limit].rstrip("_")


def _hint(v, depth=0):
    """A few readable words about the value."""
    kind = v["type"]
    if kind in ("str", "int", "float", "bool"):
        text = str(v["value"])[:200]
        if kind == "str" and not text:
            return "empty"
        return "m" + text[1:] if kind != "str" and text.startswith("-") else text
    if kind == "none":
        return "None" if depth else ""
    if kind in ("bytes", "bytearray"):
        raw = bytes.fromhex(v["hex"][:200])
        return raw.decode("ascii", "replace") if raw else "empty"
    if kind == "code":
        return v["name"]
    if kind == "blob":
        return f"{v['size']}_bytes"
    if "name" in v:
        return v["name"]
    if kind == "complex":
        return f"{v['real']['value']}_{v['imag']['value']}"
    if depth > 2:
        return ""
    if kind == "dict":
        items = [key for key, _ in v["items"][:6]]
    elif kind in ("slice", "range"):
        items = [v["start"], v["stop"], v["step"]]
    elif kind == "generic_alias":
        items = [v["origin"], v["args"]]
    elif kind == "union":
        items = [v["args"]]
    else:
        items = v["items"][:6]
    return "_".join(_hint(item, depth + 1) for item in items) or "empty"


def unique(names):
    """Number repeated names. The result depends only on the names and their order."""
    used, result = set(), []
    counters = {}
    for name in names:
        new = name
        while new in used:
            counters[name] = counters.get(name, 0) + 1
            new = f"{name}_{counters[name]}"
        used.add(new)
        result.append(new)
    return result


def labels(values):
    """One short, unique, plain name per constant of a module."""
    names = []
    for value in values:
        hint = _plain(_hint(value), _LABEL_LIMIT - len(value["type"]) - 1)
        names.append(f"{value['type']}_{hint}" if hint else value["type"])
    return unique(names)


def namespaces(modules):
    """One unique, plain namespace name per module; "" holds the shared constants."""
    return unique([
        re.sub(r"[^A-Za-z0-9_.\-]", "_", name[:_NAMESPACE_LIMIT]) if name else "shared" for name in modules])
