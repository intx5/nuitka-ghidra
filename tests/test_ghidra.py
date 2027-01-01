"""The Ghidra side, on small programs made here and, if present, on the real builds.

Runs only inside a Python that has PyGhidra, with GHIDRA_INSTALL_DIR set. The programs
are imported and analyzed by Ghidra, never run.
"""

import os
import tempfile
from pathlib import Path

import pytest

from ghidra_env import state
from makepe import block, loading_program, make_pe

pyghidra = pytest.importorskip("pyghidra")
if not os.environ.get("GHIDRA_INSTALL_DIR"):
    pytest.skip("GHIDRA_INSTALL_DIR is not set", allow_module_level=True)

BYTECODE = block(".bytecode", 1, b"X\x03abc")
URL = "{@url \"http://evil.example/\" \"click me\"}"
MAIN = block("__main__", 4, b"aurl\0l\x05u" + URL.encode() + b"\0T\x02wawb")
CHAIN = BYTECODE + block("", 2, b"nD\x00l\x01l\x02") + MAIN
OLD_CHAIN = BYTECODE + block("", 2, b"nD\x01l\x01l\x02") + MAIN
CALLS = [("", 0x000, 0), (".bytecode", None, 0), ("__main__", 0x100, 0), ("__main__", 0x100, 0)]


@pytest.fixture(scope="session", autouse=True)
def ghidra_started():
    from ghidra_env import start
    start()


@pytest.fixture
def opened():
    """Import and analyze one program in a throwaway project."""
    from ghidra_env import analyzed
    managers = []

    def open_program(data, with_project=False):
        folder = tempfile.TemporaryDirectory()
        path = Path(folder.name) / "sample.exe"
        path.write_bytes(data)
        manager = analyzed(path, folder.name)
        project, program = manager.__enter__()
        managers.append((manager, folder))
        return (project, program) if with_project else program

    yield open_program
    for manager, folder in managers:
        manager.__exit__(None, None, None)
        folder.cleanup()


def run(program, **options):
    from nuitka_labels.program import label_program
    return label_program(program, **options)


def names_at(program, rva):
    address = program.getImageBase().add(rva)
    return [str(s.getName(True)) for s in program.getSymbolTable().getSymbols(address) if not s.isDynamic()]


def comment_at(program, rva):
    from ghidra.program.model.listing import CommentType
    text = program.getListing().getComment(CommentType.REPEATABLE, program.getImageBase().add(rva))
    return None if text is None else str(text)


def test_labels_every_slot(opened):
    data, tables = loading_program(CHAIN, CALLS)
    program = opened(data)
    report = run(program)
    assert report.status == "OK" and (report.structure, report.integrity) == ("CONFIRMED", "UNCHECKED")
    assert names_at(program, tables + 0x000) == ["nuitka::shared::none"]
    assert names_at(program, tables + 0x008) == ["nuitka::shared::dict_1"]
    assert names_at(program, tables + 0x100) == ["nuitka::__main__::str_url"]
    assert names_at(program, tables + 0x108) == ["nuitka::__main__::int_5"]
    assert names_at(program, tables + 0x118) == ["nuitka::__main__::tuple_a_b"]
    assert names_at(program, tables + 0x120) == []
    assert comment_at(program, tables + 0x108) == (
        "5\n[Nuitka __main__ #1: int, structure CONFIRMED, integrity UNCHECKED]")
    assert [skipped.module for skipped in report.skipped] == [".bytecode"]
    assert (report.labeled, report.commented) == (6, 6)


def test_checksum_gives_checked_integrity(opened):
    data, tables = loading_program(OLD_CHAIN, CALLS, header=True)
    program = opened(data)
    report = run(program)
    assert (report.status, report.structure, report.integrity) == ("OK", "CONFIRMED", "CHECKED")
    assert names_at(program, tables + 0x108) == ["nuitka::__main__::int_5"]


def test_annotations_in_constants_are_not_clickable(opened):
    """Ghidra shows an annotation as its text, so a harmless comment is shown unchanged."""
    from ghidra.app.util.viewer.field import CommentUtils
    data, tables = loading_program(CHAIN, CALLS)
    program = opened(data)
    run(program)
    text = comment_at(program, tables + 0x110)
    assert "evil.example" in text and "{@" not in text
    assert str(CommentUtils.getDisplayString(URL, program)) == "click me", "the check must see a real annotation"
    assert str(CommentUtils.getDisplayString(text, program)) == text


def test_user_names_and_comments_stay(opened):
    from ghidra.program.model.listing import CommentType
    from ghidra.program.model.symbol import SourceType
    data, tables = loading_program(CHAIN, CALLS)
    program = opened(data)
    at = program.getImageBase().add(tables + 0x100)
    transaction = program.startTransaction("user")
    program.getSymbolTable().createLabel(at, "my_name", SourceType.USER_DEFINED)
    program.getListing().setComment(at.add(8), CommentType.REPEATABLE, "my comment")
    program.getListing().setComment(at.add(16), CommentType.EOL, "my other comment")
    program.endTransaction(transaction, True)
    report = run(program)
    assert names_at(program, tables + 0x100) == ["my_name"]
    assert comment_at(program, tables + 0x108) == "my comment"
    assert str(program.getListing().getComment(CommentType.EOL, at.add(16))) == "my other comment"
    assert (report.kept_labels, report.kept_comments) == (1, 1)
    assert (report.labeled, report.commented) == (5, 5)


def test_renamed_label_survives_a_second_run(opened):
    from ghidra.program.model.symbol import SourceType
    data, tables = loading_program(CHAIN, CALLS)
    program = opened(data)
    run(program)
    at = program.getImageBase().add(tables + 0x100)
    transaction = program.startTransaction("user")
    program.getSymbolTable().getPrimarySymbol(at).setName("better", SourceType.USER_DEFINED)
    program.endTransaction(transaction, True)
    report = run(program)
    assert names_at(program, tables + 0x100) == ["nuitka::__main__::better"]
    assert (report.labeled, report.commented, report.kept_labels) == (0, 0, 1)


def test_dry_run_undo_and_second_run(opened):
    data, _ = loading_program(CHAIN, CALLS)
    program = opened(data)
    before, number = state(program), program.getModificationNumber()
    report = run(program, dry_run=True)
    assert len(report.slots) == 6 and report.labeled == 0
    assert state(program) == before and program.getModificationNumber() == number
    run(program)
    after = state(program)
    assert after != before
    number = program.getModificationNumber()
    report = run(program)
    assert (report.labeled, report.commented, report.changed) == (0, 0, False)
    assert state(program) == after and program.getModificationNumber() == number
    program.undo()
    assert state(program) == before and not program.canUndo()
    program.redo()
    assert state(program) == after


def test_error_while_writing_changes_nothing(opened, monkeypatch):
    import nuitka_labels.program as module
    data, _ = loading_program(CHAIN, CALLS)
    program = opened(data)
    before = state(program)

    def fail(*args):
        raise RuntimeError("stop")

    monkeypatch.setattr(module, "_write_status", fail)
    with pytest.raises(RuntimeError):
        run(program)
    assert state(program) == before


def test_partial_result_is_visible(opened):
    broken = BYTECODE + block("", 2, b"nD\x00l\x01l\x02") + block("__main__", 3, b"l\x05l\x06\x7f")
    data, tables = loading_program(broken, CALLS)
    program = opened(data)
    report = run(program)
    assert report.status == "PARTIAL" and report.structure == "LIKELY"
    assert comment_at(program, tables + 0x100).startswith("PARTIAL RESULT")
    assert names_at(program, tables + 0x110) == []
    marks = [str(b.getComment()) for b in program.getBookmarkManager().getBookmarksIterator()
             if str(b.getCategory()) == "Nuitka"]
    assert any("PARTIAL" in mark for mark in marks) and any("unknown tag" in mark for mark in marks)
    assert "PARTIAL" in str(program.getOptions("Program Information").getString("Nuitka constants", ""))


@pytest.mark.parametrize(
    "calls, labeled, word",
    [
        # the names go to two functions, one time each
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", 0x100, 1)], 0, "loader"),
        # nothing loads anything
        ([], 0, "loader"),
        # one module with two different tables
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", 0x100, 0), ("__main__", 0x200, 0)], 2, "different"),
        # tables that overlap
        ([("", 0x100, 0), (".bytecode", None, 0), ("__main__", 0x108, 0)], 0, "overlap"),
        # table in read-only memory, in code, past the end, not aligned, in no memory
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", ("rva", 0x2000), 0)], 2, "writable"),
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", ("rva", 0x1E00), 0)], 2, "writable"),
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", 0xFF8, 0)], 2, "writable"),
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", 0x101, 0)], 2, "aligned"),
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", ("rva", 0x900000), 0)], 2, "writable"),
        # table only in a register
        ([("", 0, 0), (".bytecode", None, 0), ("__main__", None, 0)], 2, "address"),
    ],
)
def test_doubt_means_no_label(opened, calls, labeled, word):
    data, _ = loading_program(CHAIN, calls, table_bytes=0x1000)
    program = opened(data)
    before = state(program)
    report = run(program)
    assert report.labeled == labeled
    assert any(word in text for text in [report.message, *(s.reason for s in report.skipped)])
    if not labeled:
        assert state(program) == before


def test_table_address_kept_in_a_register(opened):
    data, tables = loading_program(CHAIN, CALLS, rbx=[0x180])
    program = opened(data)
    report = run(program)
    assert (report.labeled, report.skipped) == (7, [])
    assert names_at(program, tables + 0x180) == ["nuitka::.bytecode::blob_3_bytes"]


def test_one_certain_call_is_enough_for_a_table(opened):
    """A call whose table is not clear says nothing against the table that another call gives the same block to."""
    calls = [*CALLS[:3], ("__main__", None, 0)]
    report = run(opened(loading_program(CHAIN, calls)[0]))
    assert report.labeled == 6 and [s.module for s in report.skipped] == [".bytecode"]
    assert report.structure == "CONFIRMED"


@pytest.mark.parametrize("writable, labeled", [(True, 6), (False, 2)])
def test_table_in_two_blocks_of_memory(opened, writable, labeled):
    """Ghidra can cut the data of a Mach-O program into several blocks."""
    data, tables = loading_program(CHAIN, CALLS)
    program = opened(data)
    memory, middle = program.getMemory(), program.getImageBase().add(tables + 0x108)
    transaction = program.startTransaction("as Ghidra does")
    memory.split(memory.getBlock(middle), middle)
    memory.getBlock(middle).setWrite(writable)
    program.endTransaction(transaction, True)
    assert run(program).labeled == labeled


def test_table_address_in_read_only_memory(opened):
    """GCC reaches some tables through a constant pointer (.refptr)."""
    calls = [("", 0, 0), (".bytecode", None, 0), ("__main__", ("const", 0x100), 0)]
    data, tables = loading_program(CHAIN, calls)
    program = opened(data)
    report = run(program)
    assert report.labeled == 6
    assert names_at(program, tables + 0x108) == ["nuitka::__main__::int_5"]


def test_table_address_in_a_variable_is_doubt(opened):
    calls = [("", 0, 0), (".bytecode", None, 0), ("__main__", ("variable", 0x100), 0)]
    report = run(opened(loading_program(CHAIN, calls)[0]))
    assert report.labeled == 2
    assert [s.module for s in report.skipped] == [".bytecode", "__main__"]


JUMP = b"\xeb\x02\xcc\xcc"  # jmp over two bytes
SKIP = b"\x85\xc9\x74\x07"  # test ecx, ecx; jz over the next lea


@pytest.mark.parametrize("between", [b"", JUMP])
def test_last_value_of_a_register_on_the_only_path(opened, between):
    data, tables = loading_program(CHAIN, CALLS, rbx=[0x180, 0x1C0], between=between)
    program = opened(data)
    assert run(program).labeled == 7
    assert names_at(program, tables + 0x1C0) == ["nuitka::.bytecode::blob_3_bytes"]


def test_jump_between_arguments_and_call(opened):
    data, _ = loading_program(CHAIN, CALLS, before_call=JUMP)
    report = run(opened(data))
    assert (report.structure, report.labeled) == ("CONFIRMED", 6)


def test_register_with_two_values_and_two_paths_is_doubt(opened):
    report = run(opened(loading_program(CHAIN, CALLS, rbx=[0x180, SKIP, 0x1C0])[0]))
    assert report.labeled == 6
    assert [(s.module, "address" in s.reason) for s in report.skipped] == [(".bytecode", True)]


def test_register_that_calls_change_is_doubt(opened):
    """The second call finds its name in R8 only because nothing sets it again."""
    calls = [*CALLS, ("again", 0x100, 0)]
    data, _ = loading_program(CHAIN, calls)
    lea = data.rindex(b"\x4c\x8d\x05")
    data = data[:lea] + b"\x90" * 7 + data[lea + 7:]
    report = run(opened(data))
    assert any("could not be read" in problem for problem in report.problems)
    assert report.structure == "LIKELY"


def test_calls_and_blocks_must_have_the_same_names(opened):
    calls = [*CALLS, ("lost_module", 0x200, 0)]
    report = run(opened(loading_program(CHAIN, calls)[0]))
    assert (report.status, report.structure) == ("PARTIAL", "LIKELY")
    assert any("lost_module" in problem for problem in report.problems)
    report = run(opened(loading_program(CHAIN, [CALLS[0], CALLS[2], (None, 0x300, 0)])[0]))
    assert (report.status, report.structure) == ("PARTIAL", "LIKELY")


@pytest.mark.parametrize("data", [make_pe(), make_pe(resources=[(10, 27, b"KAXpayload")]),
                                  make_pe(rdata=b"\0nuitka_module_loader\0compiled_function\0")])
def test_other_programs_are_not_changed(opened, data):
    program = opened(data)
    before, number = state(program), program.getModificationNumber()
    report = run(program)
    assert report.status in ("NOT_NUITKA", "ONEFILE", "NUITKA_NO_CONSTANTS")
    assert not report.changed and state(program) == before and program.getModificationNumber() == number


SCRIPT = Path(__file__).resolve().parent.parent / "ghidra" / "NuitkaAnalysis.py"


def test_the_script_itself(opened):
    data, tables = loading_program(CHAIN, CALLS)
    project, program = opened(data, with_project=True)
    before = state(program)
    output, errors = pyghidra.ghidra_script(SCRIPT, project, program, ["dry-run"])
    assert "nothing was changed" in output and "nuitka::" not in str(state(program)), errors
    assert state(program) == before
    output, errors = pyghidra.ghidra_script(SCRIPT, project, program, ["apply"])
    assert "6 labels and 6 comments written" in output, errors
    assert names_at(program, tables + 0x108) == ["nuitka::__main__::int_5"]
    program.undo()
    assert state(program) == before
    output, _ = pyghidra.ghidra_script(SCRIPT, project, program, ["nonsense"])
    assert "Unknown arguments" in output and state(program) == before


def test_too_large_file_is_not_read(opened, monkeypatch):
    import nuitka_labels.program as module
    from nuitka_constants import Limits
    monkeypatch.setattr(module, "LIMITS", Limits(file_size=1000))
    program = opened(loading_program(CHAIN, CALLS)[0])
    monkeypatch.setattr(module, "analyze", None)
    report = run(program)
    assert (report.status, report.changed) == ("TOO_LARGE", False)


ARTIFACTS = Path(__file__).resolve().parent.parent / "artifacts"


@pytest.mark.parametrize("name", ["s03_async-nuitka-2.8.10-msvc", "s03_async-nuitka-4.4.4-msvc",
                                  "s03_async-nuitka-2.8.10-linux-arm64-lto", "s03_async-nuitka-2.8.10-macos-x86_64"])
def test_real_build_against_its_symbols(tmp_path, name):
    if not (ARTIFACTS / name).is_dir():
        pytest.skip("needs the build artifacts")
    from measure_ghidra import measure
    report, slots, labels, wrong, no_table, _, left = measure(ARTIFACTS / name, tmp_path)
    assert (report.status, report.structure, wrong, no_table, left) == ("OK", "CONFIRMED", [], {}, {})
    assert labels.keys() == slots.keys() and len(slots) > 600
