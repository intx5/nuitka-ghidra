"""Function names in Ghidra, on small programs made here."""

import pytest

from ghidra_env import state
from makepe import ONLY_BODY, block, body, creating, inlined, loading_program, other_function
from test_ghidra import ARTIFACTS, BYTECODE, ghidra_started, opened, run  # noqa: F401  (fixtures)

SLOTS = {
    "run": b"arun\0",
    "Outer.run": b"uOuter.run\0",
    "code run": b"C\xc1\x01arun\0\x33T\x02aself\0avalue\0\x02uOuter\0",
    "tick": b"atick\0",
    "code tick": b"C\xd0\x01atick\0\x08T\x01wn\x01",
    "code tock": b"C\xd0\x01atock\0\x0bT\x01wn\x01",
    "inner": b"ainner\0",
    "tick.inner": b"utick.<locals>.inner\0",
    "code inner": b"C\xc1\x01ainner\0\x0aT\x01wz\x01utick.<locals>\0",
    "twin": b"atwin\0",
    "code twin": b"C\xc0\x01atwin\0\x14T\x01wq\x01",
    "hostile": b"u{@url x}\xe2\x80\xaef\0",
    "code hostile": b"C\xc0\x01u{@url x}\xe2\x80\xaef\0\x14T\x01wq\x01",
}
AT = {name: index for index, name in enumerate(SLOTS)}
CHAIN = BYTECODE + block("", 2, b"nl\x01") + block("__main__", len(SLOTS), b"".join(SLOTS.values()))
CALLS = [("", 0x000, 0), (".bytecode", None, 0), ("__main__", 0x100, 0)]
RUN = ("function", 0, AT["run"], AT["Outer.run"], AT["code run"])
TICK = ("function", 1, AT["tick"], None, AT["code tick"])
TICK_BODY = ("body", 2, AT["tick"], None, AT["code tick"])
INNER = ("function", 3, AT["inner"], AT["tick.inner"], AT["code inner"])


def program_with(opened, *creations, **more):  # noqa: F811
    return opened(loading_program(CHAIN, CALLS, more=creating(creations), **more)[0])


def function(program, number):
    return program.getFunctionManager().getFunctionAt(program.getImageBase().add(body(number)))


def name(program, number):
    return str(function(program, number).getName(True))


def comment(program, number):
    text = function(program, number).getComment()
    return None if text is None else str(text)


def test_functions_methods_and_inner_functions(opened):  # noqa: F811
    program = program_with(opened, RUN, TICK, TICK_BODY, INNER)
    before = str(function(program, 0).getPrototypeString(False, False)).replace("FUN_140001c00", "")
    report = run(program)
    assert name(program, 0) == "nuitka::__main__::Outer::run"
    assert name(program, 1) == "nuitka::__main__::tick"
    assert name(program, 2) == "nuitka::__main__::tick__generator"
    assert name(program, 3) == "nuitka::__main__::tick::inner"
    assert comment(program, 0) == ("Outer.run(self, value)\n"
                                   "[Nuitka __main__, function, line 52, name CONFIRMED]")
    assert comment(program, 2) == ("tick(n)\n"
                                   "[Nuitka __main__, body of a generator, line 9, name CONFIRMED]")
    assert str(function(program, 0).getPrototypeString(False, False)).replace("run", "") == before
    assert [f.certainty for f in report.functions] == ["CONFIRMED"] * 4
    assert report.named == 4


ONLY = ("only", ONLY_BODY, AT["tick"], None, AT["code tick"])


def test_only_generator_of_a_program(opened):  # noqa: F811
    """MSVC then moves the address of the body into the creating function."""
    program = program_with(opened, RUN, TICK, ONLY)
    run(program)
    assert name(program, ONLY_BODY) == "nuitka::__main__::tick__generator"
    assert "CONFIRMED" in comment(program, ONLY_BODY)


def test_specialized_function_with_two_callers_is_doubt(opened):  # noqa: F811
    program = program_with(opened, RUN, TICK, ONLY, ("only", ONLY_BODY, AT["twin"], None, AT["code twin"]))
    run(program)
    assert name(program, ONLY_BODY).startswith("FUN_")


@pytest.mark.parametrize("codes, numbers, expected", [
    (["code tick"], [5], "nuitka::__main__::tick__generator"),
    (["code run", "code tick"], [5], "nuitka::__main__::tick__generator"),  # `run` is no generator
    (["code run"], [5], "FUN_"),
    (["code tick"], [5, 6], "FUN_"),  # which of the two?
    (["code tick", "code tock"], [5], "FUN_"),
])
def test_generator_created_without_a_call_is_likely(opened, codes, numbers, expected):  # noqa: F811
    def more(*arguments):
        creating([RUN])(*arguments)
        inlined([AT[code] for code in codes], numbers)(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    run(program)
    assert name(program, 5).startswith(expected)
    if expected != "FUN_":
        assert comment(program, 5).endswith("body of a generator, line 9, name LIKELY]")


def test_other_calls_with_a_function_and_a_text_mean_nothing(opened):  # noqa: F811
    def more(*arguments):
        creating([RUN, TICK])(*arguments)
        other_function(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    report = run(program)
    assert name(program, 9).startswith("FUN_") and comment(program, 9) is None
    assert (report.named, report.not_understood) == (2, 0)


def test_undo_dry_run_and_second_run(opened):  # noqa: F811
    program = program_with(opened, RUN, TICK, TICK_BODY, INNER)
    before = state(program)
    assert len(run(program, dry_run=True).functions) == 4
    assert state(program) == before
    run(program)
    after = state(program)
    assert not run(program).changed and state(program) == after
    program.undo()
    assert state(program) == before


def test_name_that_the_code_object_denies_is_not_used(opened):  # noqa: F811
    program = program_with(opened, ("function", 0, AT["twin"], None, AT["code run"]), TICK)
    run(program)
    assert name(program, 0).startswith("FUN_")
    assert "twin" in comment(program, 0) and "Outer.run" in comment(program, 0) and "CONFIRMED" not in comment(program, 0)
    assert name(program, 1).endswith("::tick")


def test_name_without_code_object_is_only_likely(opened):  # noqa: F811
    program = program_with(opened, ("function", 0, AT["run"], AT["Outer.run"], None), TICK)
    run(program)
    assert name(program, 0) == "nuitka::__main__::Outer::run"
    assert comment(program, 0).endswith("name LIKELY]")


def test_one_address_for_two_functions_is_shared(opened):  # noqa: F811
    program = program_with(opened, RUN, ("function", 0, AT["twin"], None, AT["code twin"]), TICK)
    report = run(program)
    assert name(program, 0).startswith("FUN_")
    text = comment(program, 0)
    assert "SHARED" in text and "Outer.run(self, value)" in text and "twin(q)" in text and "CONFIRMED" not in text
    assert sorted(f.certainty for f in report.functions) == ["CONFIRMED", "SHARED"]


def test_the_same_function_created_twice_is_one_function(opened):  # noqa: F811
    program = program_with(opened, RUN, RUN, TICK)
    run(program)
    assert name(program, 0) == "nuitka::__main__::Outer::run" and "CONFIRMED" in comment(program, 0)


def test_function_without_code_is_listed(opened):  # noqa: F811
    program = program_with(opened, RUN, ("function", None, AT["twin"], None, AT["code twin"]))
    report = run(program)
    assert report.without_code == [("__main__", "twin")]
    assert report.named == 1


def test_names_and_comments_of_the_user_stay(opened):  # noqa: F811
    from ghidra.program.model.symbol import SourceType
    program = program_with(opened, RUN, TICK)
    transaction = program.startTransaction("user")
    function(program, 0).setName("mine", SourceType.USER_DEFINED)
    function(program, 1).setComment("my note")
    program.endTransaction(transaction, True)
    report = run(program)
    assert name(program, 0) == "mine" and comment(program, 1) == "my note"
    assert name(program, 1).endswith("::tick") and "CONFIRMED" in comment(program, 0)
    assert (report.named, report.kept_functions) == (1, 1)


def test_hostile_function_name(opened):  # noqa: F811
    program = program_with(opened, ("function", 0, AT["hostile"], None, AT["code hostile"]), TICK)
    run(program)
    assert name(program, 0).isascii() and not set(name(program, 0)) & set("{}@<> ")
    assert "{@" not in comment(program, 0) and "\u202e" not in comment(program, 0)


def test_module_start_function(opened):  # noqa: F811
    program = program_with(opened, RUN, entries=["__main__"])
    run(program)
    entry = program.getFunctionManager().getFunctionAt(program.getImageBase().add(0x1000))
    assert str(entry.getComment()) == ("module __main__\nUSER_CANDIDATE: the main program\n"
                                       "[Nuitka __main__, module start, name CONFIRMED]")


def test_module_start_that_loads_the_constants_in_a_helper(opened):  # noqa: F811
    program = program_with(opened, RUN, entries=["__main__"], start=True)
    run(program)
    functions, base = program.getFunctionManager(), program.getImageBase()
    start = functions.getFunctionAt(base.add(0x1B00))
    assert str(start.getName(True)) == "nuitka::__main__::module_start" and "CONFIRMED" in str(start.getComment())
    assert functions.getFunctionAt(base.add(0x1000)).getComment() is None


def test_module_start_needs_the_table_of_modules(opened):  # noqa: F811
    program = program_with(opened, RUN)
    run(program)
    entry = program.getFunctionManager().getFunctionAt(program.getImageBase().add(0x1000))
    assert entry.getComment() is None or "module start" not in str(entry.getComment())


@pytest.mark.parametrize("name", ["s03_async-nuitka-2.8.10-msvc", "s01_class-nuitka-4.4.4-mingw64"])
def test_real_build_against_its_symbols(tmp_path, name):  # noqa: F811
    from measure_functions import compare, measure
    if not (ARTIFACTS / name).is_dir():
        pytest.skip("needs the build artifacts")
    _, found, places, _, _, _ = measure(ARTIFACTS / name, tmp_path)
    total, right, shared, wrong, missing = compare(found, places)
    assert (wrong, missing) == ([], [])
    assert sum(right.values()) == sum(total.values()) - sum(shared.values()) > 10
