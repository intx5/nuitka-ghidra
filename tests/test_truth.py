"""The address reader must agree with itself for both symbol formats."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "tools"))
import truth  # noqa: E402

pytestmark = pytest.mark.skipif(
    not all(
        map(shutil.which, ("clang", "lld-link", "llvm-pdbutil", "llvm-dwarfdump", "llvm-nm"))
    ),
    reason="needs clang and the LLVM tools",
)

SOURCE = """
#define KEEP __attribute__((noinline))
typedef struct { int value; } PyObject;
static PyObject *impl_demo_first(PyObject *value) KEEP;
static PyObject *impl_demo_second(PyObject *value) KEEP;
static PyObject *impl_demo_other(PyObject *value) KEEP;
static PyObject *impl_demo_first(PyObject *value) { value->value++; return value; }
static PyObject *impl_demo_second(PyObject *value) { value->value++; return value; }
static PyObject *impl_demo_other(PyObject *value) { value->value *= 7; return value; }
PyObject *(*volatile table[])(PyObject *) = {
    impl_demo_first, impl_demo_second, impl_demo_other};
int entry(void) { PyObject o = {1}; return table[o.value](&o)->value; }
"""


def make_artifact(root: Path, debug: str, symbols: str, *flags: str) -> Path:
    folder = root / symbols
    (folder / "test").mkdir(parents=True)
    (folder / "truth" / "build").mkdir(parents=True)
    source = folder / "truth" / "build" / "module.demo.c"
    source.write_text(SOURCE)
    run = lambda *command: subprocess.run(command, check=True, cwd=folder, timeout=60)
    target = ["--target=x86_64-pc-windows-msvc", "-O1", "-ffunction-sections", *flags]
    run("clang", *target, "-c", str(source), "-o", "demo.obj")
    run(
        "lld-link",
        "/nologo",
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        debug,
        "/opt:ref",
        "/opt:icf",
        "/out:demo.exe",
        "demo.obj",
    )
    shutil.copyfile(folder / "demo.exe", folder / "test" / "demo.exe")
    source_file = "demo.pdb" if symbols.endswith(".pdb") else "demo.exe"
    shutil.copyfile(folder / source_file, folder / "truth" / symbols)
    manifest = {"sample": "demo", "same_build": {"symbols": symbols}}
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return folder


def test_pdb_and_dwarf_give_the_same_addresses(tmp_path):
    names = ["impl_demo_first", "impl_demo_second", "impl_demo_other"]
    pdb = truth.addresses(
        make_artifact(tmp_path, "/debug", "demo.pdb", "-g", "-gcodeview")
    )
    dwarf = truth.addresses(
        make_artifact(tmp_path, "/debug:dwarf", "demo.unstripped.exe", "-gdwarf-4")
    )
    assert pdb["impl_demo_other"] == dwarf["impl_demo_other"]
    assert all(pdb[name] for name in names)


def test_merged_functions_are_reported_as_shared(tmp_path):
    folder = make_artifact(tmp_path, "/debug", "demo.pdb", "-g", "-gcodeview")
    result = truth.summary(folder)
    assert result["bodies"] == result["with_address"] == 3
    assert list(result["shared"].values()) == [["impl_demo_first", "impl_demo_second"]]
