"""The Python name and the real address of every compiled function of a build.

Names come from Nuitka's generated C code and its .const files, addresses from the symbols.
Nothing here comes from our own code.

    python tests/tools/function_truth.py ARTIFACT_FOLDER...
"""

import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import consttruth
import truth

_CREATE = re.compile(r"Nuitka_(Function|Generator|Coroutine|Asyncgen)_New\(([^;]*?)\);", re.S)
_NUMBERED = re.compile(r"^(mod_consts|global_constants)\[(\d+)\]$")
_FIELD = re.compile(r"^PyObject \* ?(\w+);", re.M)
_SHARED = re.compile(r"^#define (const_\w+) global_constants\[(\d+)\]", re.M)


@dataclass(frozen=True)
class Truth:
    c_name: str
    module: str
    name: str
    qualname: str
    kind: str  # function, method, or the body of a generator, coroutine or asyncgen
    addresses: tuple  # RVAs


def _module_struct(source):
    """Field names of ModuleConstants in table order (4.4.4)."""
    match = re.search(r"typedef struct (?:\w+ )?\{(.*?)\}\s*ModuleConstants;|struct ModuleConstants \{(.*?)\};", source, re.S)
    return {name: index for index, name in enumerate(_FIELD.findall(match[1] or match[2]))} if match else {}


def _creations(source):
    for match in _CREATE.finditer(source):
        text = "\n".join(line for line in match[2].splitlines() if not line.lstrip().startswith(("#", "//")))
        arguments = [part.strip() for part in re.split(r",(?![^()]*\))", text)]
        if arguments[0] == "tstate":
            del arguments[0]
        if match[1] != "Function":
            del arguments[1]  # the module
        yield match[1].lower(), arguments[:3]


def functions(folder):
    build = folder / "truth" / "build"
    values = consttruth.constants(build)
    known = truth.addresses(folder)
    headers = "\n".join(path.read_text("utf-8", "replace") for path in build.glob("*.h"))
    shared = {name: int(index) for name, index in _SHARED.findall(headers)}
    found, without_code = [], []
    for path in sorted(build.glob("module.*.c")):
        module = path.name[len("module."):-len(".c")]
        source = path.read_text("utf-8", "replace")
        fields = _module_struct(source)

        def text(expression):
            if expression == "NULL":
                return None
            if match := _NUMBERED.match(expression):
                block, index = ("" if match[1] == "global_constants" else module), int(match[2])
            elif expression.startswith("mod_consts."):
                block, index = module, fields[expression[len("mod_consts."):]]
            else:
                block, index = "", shared[expression]
            value = values[block][index]
            assert value["type"] == "str", (expression, value)
            return value["value"]

        for kind, (body, name, qualname) in _creations(source):
            name = text(name)
            qualname = text(qualname) or name
            if kind == "function" and "." in qualname and not qualname.rpartition(".")[0].endswith("<locals>"):
                kind = "method"
            if body == "NULL":
                without_code.append((module, qualname))
                continue
            places = tuple(sorted({rva for rva, _ in known.get(body, ())}))
            found.append(Truth(body, module, name, qualname, kind, places))
    return found, without_code


if __name__ == "__main__":
    for argument in map(Path, sys.argv[1:]):
        found, without_code = functions(argument)
        print(argument.name, dict(Counter(item.kind for item in found)), "without code:", len(without_code),
              "not in the symbols:", [item.c_name for item in found if not item.addresses],
              "same name twice:", len(found) - len({item.c_name for item in found}))
