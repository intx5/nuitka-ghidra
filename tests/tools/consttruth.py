"""The right values, read from Nuitka's own `.const` files and not from our decoder.

Nuitka writes every constant as a pickle and encodes the blob from these files. Nothing
is unpickled here: `pickletools.genops` only lists the operations, and the code below
follows them on inert data. No name is imported and nothing is called.
"""

import builtins
import hashlib
import json
import pickletools
import struct
from dataclasses import dataclass, field
from pathlib import Path

_MARK = object()


@dataclass(frozen=True)
class Name:
    module: str
    name: str


@dataclass
class Object:
    kind: Name
    args: tuple = ()
    state: dict = field(default_factory=dict)


@dataclass
class Items:
    kind: str
    items: list


def _streams(path):
    """The memo lives on from one pickle to the next, as in Nuitka's writer."""
    with open(path, "rb") as file:
        size = path.stat().st_size
        memo = []
        while file.tell() < size:
            yield _one(file, memo)


def _one(file, memo):
    stack = []

    def since_mark():
        at = len(stack) - 1 - next(n for n, x in enumerate(reversed(stack)) if x is _MARK)
        items = stack[at + 1:]
        del stack[at:]
        return items

    for op, arg, _ in pickletools.genops(file):
        name = op.name
        if name in ("PROTO", "FRAME"):
            pass
        elif name == "STOP":
            assert len(stack) == 1
            return stack[0]
        elif name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "BININT", "BININT1", "BININT2",
                      "LONG1", "LONG4", "BINFLOAT"):
            stack.append(arg)
        elif name in ("SHORT_BINBYTES", "BINBYTES", "BINBYTES8"):
            stack.append(arg if isinstance(arg, bytes) else arg.encode("latin-1"))
        elif name == "BYTEARRAY8":
            stack.append(bytearray(arg))
        elif name in ("NONE", "NEWTRUE", "NEWFALSE"):
            stack.append({"NONE": None, "NEWTRUE": True, "NEWFALSE": False}[name])
        elif name == "MARK":
            stack.append(_MARK)
        elif name == "MEMOIZE":
            memo.append(stack[-1])
        elif name in ("BINGET", "LONG_BINGET"):
            stack.append(memo[arg])
        elif name == "EMPTY_TUPLE":
            stack.append(())
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            count = int(name[-1])
            stack[-count:] = [tuple(stack[-count:])]
        elif name == "TUPLE":
            stack.append(tuple(since_mark()))
        elif name == "FROZENSET":
            stack.append(Items("frozenset", since_mark()))
        elif name in ("EMPTY_LIST", "EMPTY_SET", "EMPTY_DICT"):
            stack.append(Items(name[6:].lower(), []))
        elif name in ("APPENDS", "ADDITEMS"):
            items = since_mark()
            stack[-1].items.extend(items)
        elif name == "APPEND":
            item = stack.pop()
            stack[-1].items.append(item)
        elif name in ("SETITEM", "SETITEMS"):
            items = since_mark() if name == "SETITEMS" else [stack.pop(-2), stack.pop()]
            stack[-1].items.extend(zip(items[::2], items[1::2]))
        elif name == "STACK_GLOBAL":
            stack[-2:] = [Name(*stack[-2:])]
        elif name in ("NEWOBJ", "REDUCE"):
            args = stack.pop()
            stack[-1] = Object(stack[-1], args)
        elif name == "BUILD":
            state = stack.pop()
            for part in state if isinstance(state, tuple) else (state,):
                stack[-1].state.update(part.items if part else ())
        else:
            raise ValueError(f"unexpected pickle operation {name}")


def _float(number):
    raw = struct.pack(">d", number)
    text = ("-nan" if raw[0] & 0x80 else "nan") if number != number else repr(number)
    return {"type": "float", "value": text, "bits": raw.hex()}


_CODE_KINDS = {"CodeObjectSpec": "function", "CodeObjectSpecModule": "module",
               "CodeObjectSpecClass": "class", "CodeObjectSpecGeneratorExpression": "genexpr"}


def value(v):
    """The same JSON form that the decoder promises."""
    if v is None:
        return {"type": "none"}
    if isinstance(v, bool):
        return {"type": "bool", "value": v}
    if isinstance(v, int):
        return {"type": "int", "value": str(v) if v.bit_length() <= 1024 else hex(v)}
    if isinstance(v, float):
        return _float(v)
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raw = v.encode("utf-8", "surrogatepass")
            return {"type": "str", "value": raw.decode("utf-8", "replace"), "utf8_hex": raw.hex(), "lossy": True}
        return {"type": "str", "value": v}
    if isinstance(v, (bytes, bytearray)):
        return {"type": type(v).__name__, "hex": v.hex()}
    if isinstance(v, tuple):
        return {"type": "tuple", "items": [value(i) for i in v]}
    if isinstance(v, Items):
        if v.kind == "dict":
            return {"type": "dict", "items": [[value(a), value(b)] for a, b in v.items]}
        return {"type": v.kind, "items": [value(i) for i in v.items]}
    if isinstance(v, Name):
        assert v.module == "builtins", v
        real = getattr(builtins, v.name)
        exception = isinstance(real, type) and issubclass(real, BaseException)
        return {"type": "exception" if exception else "builtin", "name": v.name}
    kind, args, state = v.kind.name, v.args, v.state
    if v.kind.module == "builtins":
        if kind == "complex":
            return {"type": "complex", "real": _float(args[0]), "imag": _float(args[1])}
        assert kind in ("slice", "range")
        return {"type": kind, **dict(zip(("start", "stop", "step"), map(value, args)))}
    if kind == "BuiltinAnonValue":
        return {"type": "builtin_type", "name": state["anon_name"]}
    if kind == "BuiltinSpecialValue":
        return {"type": "special", "name": state["value"].replace("Py_SysVersionInfo", "sys.version_info")}
    if kind == "BuiltinGenericAliasValue":
        return {"type": "generic_alias", "origin": value(state["origin"]), "args": value(state["args"])}
    if kind == "BuiltinUnionTypeValue":
        return {"type": "union", "args": value(state["args"])}
    if kind == "BlobData":
        data = state["data"]
        return {"type": "blob", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if kind in _CODE_KINDS:
        return _code(_CODE_KINDS[kind], state)
    raise ValueError(f"unexpected object {v.kind}")


def _code(kind, state):
    future = state["future_spec"].state
    return {
        "type": "code", "kind": kind, "name": state["co_name"], "qualname": state["co_qualname"],
        "line": state["line_number"], "varnames": list(state["co_varnames"]), "argcount": state["co_argcount"],
        "freevars": list(state["co_freevars"]), "kwonly": state["co_kwonlyargcount"],
        "posonly": state["co_posonlyargcount"],
        "execution": {"Generator": "generator", "Coroutine": "coroutine",
                      "Asyncgen": "async_generator"}.get(state["co_kind"], "normal"),
        "optimized": state["is_optimized"], "newlocals": state["new_locals"],
        "varargs": state["co_has_starlist"], "varkw": state["co_has_stardict"],
        # The others are always on in Python 3.12, and Nuitka does not write them then.
        "futures": [name for key, name in (("unicode_literals", "unicode_literals"),
                                           ("future_annotations", "annotations"), ("barry_bdfl", "barry_as_bdfl"))
                    if future[key]],
        "nofree": False,
    }


def comparable(v):
    """Sets have no order, and the place of blob data is not part of its value."""
    if isinstance(v, dict):
        v = {key: comparable(item) for key, item in v.items() if key != "data_offset"}
        if v.get("type") in ("set", "frozenset"):
            v["items"] = sorted(v["items"], key=lambda item: json.dumps(item, sort_keys=True))
        return v
    return [comparable(item) for item in v] if isinstance(v, list) else v


def block_name(path):
    name = path.name[: -len(".const")]
    if name == "__constants":
        return ""
    return "." + name[2:] if name in ("__bytecode", "__files") else name[len("module."):]


def constants(folder):
    """Block name -> right values in slot order, from a Nuitka build folder."""
    return {block_name(path): [value(v) for v in _streams(path)] for path in sorted(Path(folder).glob("*.const"))}
