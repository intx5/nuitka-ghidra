"""Checks for the build verification tool, using small real PE files."""

import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pefile
import pytest

sys.path.insert(0, str(Path(__file__).parent / "tools"))
import artifact  # noqa: E402

needs_llvm = pytest.mark.skipif(
    not all(map(shutil.which, ("clang", "lld-link", "llvm-strip", "llvm-objcopy"))),
    reason="needs clang and the LLVM tools",
)

PAYLOAD = b"__main__\0" + struct.pack("<I", 4) + b"\x01\x00n."
BLOB = struct.pack("<II", zlib.crc32(PAYLOAD), len(PAYLOAD)) + PAYLOAD


def link(folder: Path, name: str, constant: int, *flags: str) -> Path:
    data = ",".join(str(byte) for byte in BLOB)
    source = folder / f"{name}.c"
    source.write_text(
        f"__declspec(dllexport) const unsigned char blob[] = {{{data}}};\n"
        f"__declspec(noinline) int impl_demo(int x) {{ return x * {constant}; }}\n"
        "int entry(void) { return impl_demo(blob[0]); }\n"
    )
    target = ["--target=x86_64-pc-windows-msvc", "-O1", "-g", "-gcodeview"]
    run = lambda *command: subprocess.run(command, check=True, cwd=folder, timeout=60)
    run("clang", *target, "-c", source.name, "-o", f"{name}.obj")
    run(
        "lld-link",
        "/nologo",
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        *flags,
        f"/out:{name}.exe",
        f"{name}.obj",
    )
    return folder / f"{name}.exe"


@needs_llvm
def test_pdb_guid_ties_symbols_to_one_build(tmp_path):
    first = link(tmp_path, "first", 3, "/debug")
    second = link(tmp_path, "second", 5, "/debug")
    with pefile.PE(str(first)) as pe:
        in_exe = artifact.exe_pdb_guid(pe)
    assert in_exe == artifact.pdb_guid(first.with_suffix(".pdb").read_bytes())
    assert in_exe != artifact.pdb_guid(second.with_suffix(".pdb").read_bytes())


@needs_llvm
def test_symbols_are_in_the_pdb_and_not_in_the_exe(tmp_path):
    exe = link(tmp_path, "first", 3, "/debug")
    names = ["impl_demo"]
    assert artifact.names_present(names, exe.with_suffix(".pdb").read_bytes()) == names
    assert artifact.names_present(names, exe.read_bytes()) == []


@needs_llvm
def test_strip_keeps_code_and_a_changed_byte_is_noticed(tmp_path):
    exe = link(tmp_path, "gnu", 3, "/debug:dwarf")
    stripped = tmp_path / "stripped.exe"
    subprocess.run(
        ["llvm-strip", "--strip-all", "-o", str(stripped), str(exe)], check=True
    )
    with pefile.PE(str(exe)) as before, pefile.PE(str(stripped)) as after:
        names = {section["name"] for section in artifact.require_same_code(before, after)}
    assert ".text" in names

    image = bytearray(stripped.read_bytes())
    with pefile.PE(data=bytes(image)) as pe:
        text = next(s for s in pe.sections if s.Name.startswith(b".text"))
        image[text.PointerToRawData] ^= 0xFF
    with pefile.PE(str(exe)) as before, pefile.PE(data=bytes(image)) as after:
        with pytest.raises(artifact.ArtifactError, match=r"changed in \['.text'\]"):
            artifact.require_same_code(before, after)


@needs_llvm
def test_added_resources_are_not_a_code_change(tmp_path):
    exe = link(tmp_path, "gnu", 3, "/debug:dwarf")
    resources = tmp_path / "resources.bin"
    resources.write_bytes(BLOB)
    finished = tmp_path / "finished.exe"
    subprocess.run(
        [
            "llvm-objcopy",
            "--strip-all",
            f"--add-section=.rsrc={resources}",
            "--set-section-flags=.rsrc=alloc,data,readonly",
            str(exe),
            str(finished),
        ],
        check=True,
    )
    with pefile.PE(str(exe)) as before, pefile.PE(str(finished)) as after:
        assert any(s.Name.startswith(b".rsrc") for s in after.sections)
        artifact.require_same_code(before, after)


@needs_llvm
def test_blob_is_located_by_exact_content(tmp_path):
    image = link(tmp_path, "first", 3).read_bytes()
    with pefile.PE(data=image) as pe:
        found = artifact.locate_blob(pe, image, BLOB)
        assert found["section"] == ".rdata"
        assert found["has_crc_size_header"] is True
        assert found["is_rcdata_3"] is False
        with pytest.raises(artifact.ArtifactError, match="not in the executable"):
            artifact.locate_blob(pe, image, BLOB + b"x")


def test_body_names_ignores_forward_declarations(tmp_path):
    code = tmp_path / "module.demo.c"
    code.write_text(
        "static PyObject *impl_demo$$$function__1_f(PyThreadState *tstate, int a);\n"
        "static PyObject *impl_demo$$$function__2_g(PyThreadState *tstate, int a) {\n"
        "}\n"
        "static PyObject *demo$$$function__3_h$$$genexpr__1_genexpr_context("
        "struct Nuitka_GeneratorObject *generator, PyObject *value) {\n"
        "}\n"
    )
    assert artifact.body_names([code]) == [
        "demo$$$function__3_h$$$genexpr__1_genexpr_context",
        "impl_demo$$$function__2_g",
    ]


def test_pdb_guid_rejects_other_files():
    with pytest.raises(artifact.ArtifactError):
        artifact.pdb_guid(b"MZ" + bytes(100))
