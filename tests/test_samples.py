"""Decoded values against two sources of truth, for the builds in artifacts/.

The builds are not in the repository; without them these tests are skipped.
s08 and one MinGW64 build are held out: they are measured by hand at the end of a
stage with tests/tools/measure.py, and never here.
"""

import ast
from pathlib import Path

import pytest

import measure
from nuitka_constants import analyze_file

ROOT = Path(__file__).resolve().parent.parent
HELD_OUT = ("s08_", "s06_nested-nuitka-2.8.10-mingw64", "s06_nested-nuitka-4.4.4-mingw64")
ONEFILE = sorted((ROOT / "artifacts").glob("s*-onefile"))
BUILDS = [p for p in sorted((ROOT / "artifacts").glob("s*")) if not p.name.startswith(HELD_OUT) and p not in ONEFILE]

pytestmark = pytest.mark.skipif(not BUILDS, reason="needs the build artifacts")
each_build = pytest.mark.parametrize("folder", BUILDS, ids=lambda p: p.name)


@pytest.mark.skipif(not ONEFILE, reason="needs the onefile builds")
@pytest.mark.parametrize("folder", ONEFILE, ids=lambda p: p.name)
def test_onefile_is_recognized(folder):
    result = analyze_file(next((folder / "test").glob("*.exe")))
    assert result["status"] == "ONEFILE" and result["blocks"] == []


@each_build
def test_every_value_is_what_nuitka_was_given(folder):
    report = measure.measure(*measure.program_of(folder))
    assert report["wrong"] == [] and report["missing"] == []
    assert report["result"]["status"] == "OK" and report["total"] > 400
    layout = "2.8" if "2.8.10" in folder.name else "4.4"
    assert report["result"]["version"]["layout"] == layout


def leaves(value):
    if isinstance(value, dict):
        if value.get("type") in ("str", "bytes", "bytearray", "int"):
            yield value["type"].replace("bytearray", "bytes"), value.get("utf8_hex") or value.get("value") or value.get("hex", "")
        if value.get("type") == "float":
            yield "float", value["bits"]
        for item in value.values():
            yield from leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from leaves(item)


def source_constants(tree):
    """Text and bytes literals. Parts of f-strings and docstrings have rules of their own."""
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            skip.update(map(id, ast.walk(node)))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and ast.get_docstring(node, False):
            skip.add(id(node.body[0].value))
        if isinstance(node, ast.Compare):  # `if __name__ == "__main__"` is decided while compiling
            skip.update(map(id, ast.walk(node)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in skip and isinstance(node.value, (str, bytes)):
            yield node.value


@each_build
def test_text_of_the_source_is_found(folder):
    source = ROOT / "tests" / "samples" / (folder.name.split("-nuitka-")[0] + ".py")
    result = measure.analyze_file(measure.program_of(folder)[0])
    found = {leaf for block in result["blocks"] if block["name"] in ("", "__main__")
             for constant in block["constants"] for leaf in leaves(constant["value"])}
    missing = []
    for value in source_constants(ast.parse(source.read_text("utf-8"))):
        if isinstance(value, bytes):
            key = "bytes", value.hex()
        else:
            raw = value.encode("utf-8", "surrogatepass")
            try:
                key = "str", raw.decode("utf-8")
            except UnicodeDecodeError:
                key = "str", raw.hex()
        if key not in found:
            missing.append(value)
    assert missing == []


def source_functions(node, prefix="", inside_function=False):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = prefix + child.name
            is_class = isinstance(child, ast.ClassDef)
            if not is_class:
                a = child.args
                yield (name, child.lineno, len(a.posonlyargs) + len(a.args), len(a.kwonlyargs), len(a.posonlyargs),
                       bool(a.vararg), bool(a.kwarg))
            yield from source_functions(child, name + ("." if is_class else ".<locals>."))
        else:
            yield from source_functions(child, prefix)


@pytest.mark.parametrize("folder", [p for p in BUILDS if "-4.4.4-" in p.name], ids=lambda p: p.name)
def test_code_objects_match_the_source(folder):
    source = ROOT / "tests" / "samples" / (folder.name.split("-nuitka-")[0] + ".py")
    expected = {f[0]: f for f in source_functions(ast.parse(source.read_text("utf-8")))}
    result = measure.analyze_file(measure.program_of(folder)[0])
    found = {}
    for constant in next(b for b in result["blocks"] if b["name"] == "__main__")["constants"]:
        v = constant["value"]
        if v["type"] == "code" and v["kind"] == "function" and v["name"] != "<lambda>":
            found[v["qualname"]] = (v["qualname"], v["line"], v["argcount"], v["kwonly"], v["posonly"], v["varargs"], v["varkw"])
    assert bool(found) == bool(expected) and {k: v for k, v in found.items() if expected.get(k) != v} == {}
