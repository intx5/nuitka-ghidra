"""Modules and bookmarks in Ghidra, on small programs made here."""

import subprocess
from pathlib import Path

import pytest

from ghidra_env import state
from makepe import block, loading_program
from test_ghidra import ARTIFACTS, ghidra_started, opened, pyghidra, run  # noqa: F401  (fixtures)

GHIDRA = Path(__file__).resolve().parent.parent / "ghidra"
BYTECODE = block(".bytecode", 2, b"X\x03abcX\x02de")
MAIN = block("__main__", 3, b"uhttp://evil.example/a\0l\x05uHKLM\\Software\\{@url x}\0")
LIBRARY = block("requests.api", 2, b"uhttps://lib.example/{@url x}\0u10.0.0.7\0")
OWN = block("helper", 1, b"T\x02u/etc/passwd\0uftp://b.example\0")
CHAIN = BYTECODE + block("", 2, b"D\x00uhttp://both.example\0") + LIBRARY + OWN + MAIN
CALLS = [("", 0x000, 0), (".bytecode", None, 0), ("requests.api", 0x040, 0), ("helper", 0x080, 0), ("__main__", 0x100, 0)]
ENTRIES = [("json.decoder", 1, 2), ("strange", 0, 99), "__main__"]


def program_with(opened, **more):  # noqa: F811
    data, tables = loading_program(CHAIN, CALLS, entries=ENTRIES, **more)
    program = opened(data)
    return program, program.getImageBase().add(tables)


def marks(program):
    return {(str(b.getAddress()), str(b.getCategory())): str(b.getComment())
            for b in program.getBookmarkManager().getBookmarksIterator()
            if str(b.getCategory()).startswith("Nuitka") and str(b.getTypeString()) == "Info"}


def test_modules_are_sorted_and_none_is_left_out(opened):  # noqa: F811
    report = run(program_with(opened)[0], dry_run=True)
    assert [(m.name, m.group, m.compiled) for m in report.modules] == [
        ("__main__", "USER_CANDIDATE", True), ("helper", "USER_CANDIDATE", True),
        ("requests.api", "KNOWN_LIBRARY", True), ("json.decoder", "STDLIB", False)]
    assert report.unnamed_modules == 1, "the size in the entry of `strange` is wrong, so its name is not used"
    text = report.summary()
    for word in ("USER_CANDIDATE", "helper", "requests.api", "json.decoder", "name only", "1 module stored as bytecode without a name"):
        assert word in text


def test_bookmarks(opened):  # noqa: F811
    program, table = program_with(opened)
    report = run(program)
    at = lambda offset: str(table.add(offset))
    assert marks(program) == {
        (at(0x100), "Nuitka URL"): "__main__: hxxp[://]evil[.]example/a",
        (at(0x110), "Nuitka registry"): "__main__: HKLM\\Software\\{\\x40url x}",
        (at(0x080), "Nuitka URL"): "helper: ftp[://]b[.]example",
        (at(0x080), "Nuitka path"): "helper: /etc/passwd",
        (at(0x008), "Nuitka URL"): "shared constants: hxxp[://]both[.]example",
        (at(0x040), "Nuitka URL (library)"): "requests.api: hxxps[://]lib[.]example/",
        (at(0x048), "Nuitka IP (library)"): "requests.api: 10[.]0[.]0[.]7",
    }
    assert [found.module for found in report.indicators] == ["__main__", "__main__", "helper", "helper", "", "requests.api",
                                                            "requests.api"]
    assert report.marked == 7
    assert "http:" not in report.summary() and "hxxp[://]evil[.]example/a" in report.summary()


def test_bookmarks_of_the_user_stay_and_undo_removes_ours(opened):  # noqa: F811
    from ghidra.program.model.listing import BookmarkType
    program, table = program_with(opened)
    transaction = program.startTransaction("user")
    program.getBookmarkManager().setBookmark(table.add(0x100), BookmarkType.INFO, "Nuitka URL", "mine")
    program.getBookmarkManager().setBookmark(table.add(0x100), BookmarkType.NOTE, "todo", "mine")
    program.endTransaction(transaction, True)
    before = state(program)
    run(program)
    after = state(program)
    assert marks(program)[str(table.add(0x100)), "Nuitka URL"] == "mine"
    assert not run(program).changed and state(program) == after
    program.undo()
    assert state(program) == before


def test_modules_and_indicators_are_reported_without_a_loader(opened):  # noqa: F811
    report = run(opened(loading_program(CHAIN, [])[0]))
    assert not report.changed and report.structure == "LIKELY"
    assert [m.name for m in report.modules] == ["__main__", "helper", "requests.api"]
    assert len(report.indicators) == 7 and report.indicators[0].address is None
    assert report.unnamed_modules == 2


@pytest.mark.parametrize("name", ["s03_async-nuitka-2.8.10-msvc", "s03_async-nuitka-4.4.4-msvc"])
def test_real_build_bytecode_modules(tmp_path, name):
    import re
    if not (ARTIFACTS / name).is_dir():
        pytest.skip("needs the build artifacts")
    from ghidra_env import analyzed
    path = tmp_path / "sample.exe"
    path.write_bytes(next((ARTIFACTS / name / "test").glob("*.exe")).read_bytes())
    with analyzed(path, tmp_path) as (_, program):
        report = run(program, dry_run=True)
    listed = {m.name for m in report.modules if not m.compiled}
    names = set(re.findall(r'\{\s*"([^"]+)"', (ARTIFACTS / name / "truth" / "build" / "__loader.c").read_text()))
    count = next(b["count"] for b in report.result["blocks"] if b["name"] == ".bytecode")
    assert report.unnamed_modules == 0 and len(listed) == count and listed <= names


def headless(folder, *script):
    """Run Ghidra's own headless analyzer, which has no PyGhidra."""
    import os
    install = Path(os.environ["GHIDRA_INSTALL_DIR"])
    path = Path(folder) / "sample.exe"
    path.write_bytes(loading_program(CHAIN, CALLS)[0])
    options = " ".join(f"-Dapplication.{kind}dir={folder}/{kind}" for kind in ("settings", "cache", "temp"))
    done = subprocess.run([str(install / "support" / "analyzeHeadless"), str(folder), "p", "-import", str(path), "-scriptPath",
                           str(GHIDRA), "-postScript", *script, "-deleteProject"], capture_output=True, text=True, timeout=200,
                          env={**os.environ, "_JAVA_OPTIONS": options})
    return done.stdout + done.stderr


def test_without_pyghidra_the_user_learns_what_to_do(tmp_path):
    output = headless(tmp_path, "NuitkaGhidra.java", "dry-run")
    assert "PyGhidra" in output and "pyghidraRun" in output and "Nothing was changed" in output


def test_the_menu_entry_runs_the_analysis(opened):  # noqa: F811
    from generic.jar import ResourceFile
    from ghidra.app.script import GhidraScriptUtil
    from java.io import File
    data, _ = loading_program(CHAIN, CALLS, entries=ENTRIES)
    project, program = opened(data, with_project=True)
    before = state(program)
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        GhidraScriptUtil.getBundleHost().enable(ResourceFile(File(str(GHIDRA))))  # as the script manager does
        output, errors = pyghidra.ghidra_script(GHIDRA / "NuitkaGhidra.java", project, program, ["dry-run"])
        assert "Dry run, nothing was changed" in output, (output, errors)
        assert state(program) == before
        output, errors = pyghidra.ghidra_script(GHIDRA / "NuitkaGhidra.java", project, program, ["apply"])
        assert "7 bookmarks" in output, (output, errors)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
