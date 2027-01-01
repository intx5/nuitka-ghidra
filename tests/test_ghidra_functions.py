"""Function names in Ghidra, on small programs made here."""

import pytest

from ghidra_env import state
from makepe import ONLY_BODY, assembled, block, body, creating, inlined, loading_program, making_code, other_function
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
    "names": b"T\x02aself\0avalue\0",
    "genexpr": b"u<genexpr>\0",
    "tick.genexpr": b"utick.<locals>.<genexpr>\0",
    "code genexpr": b"C\xd1\x01u<genexpr>\0\x0cT\x01u.0\0\x01utick.<locals>\0",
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


SHORT = ("short", 2, AT["tick"], None, AT["code tick"])


def test_creating_function_without_qualname(opened):  # noqa: F811
    """GCC leaves the argument out if it is NULL in all calls. The name is the qualname then."""
    program = program_with(opened, RUN, TICK, SHORT)
    report = run(program)
    assert name(program, 2) == "nuitka::__main__::tick__generator"
    assert comment(program, 2) == "tick(n)\n[Nuitka __main__, body of a generator, line 9, name CONFIRMED]"
    assert report.not_understood == 0


def test_missing_qualname_that_the_code_object_denies(opened):  # noqa: F811
    """`inner` alone is not the whole name of tick.<locals>.inner."""
    program = program_with(opened, RUN, SHORT, ("short", 3, AT["inner"], None, AT["code inner"]))
    run(program)
    assert name(program, 2).endswith("::tick__generator")
    assert name(program, 3).startswith("FUN_") and "CONFIRMED" not in (comment(program, 3) or "")


@pytest.mark.parametrize("dropped, shown", [
    ([], True),
    (["freevars"], True),
    (["kwonly", "posonly"], True),
    (["freevars", "kwonly", "posonly"], True),
    (["freevars", "posonly"], False),  # is the second number kwonly or posonly?
])
def test_code_objects_that_are_made_when_the_module_starts(opened, dropped, shown):  # noqa: F811
    """2.8 keeps them in variables. GCC leaves out the arguments that are the same in all calls."""
    objects = [(0x700, AT["run"], AT["Outer.run"], AT["names"], 52, 3, 2),
               (0x708, AT["twin"], AT["twin"], AT["names"], 60, 3, 0)]

    def more(*arguments):
        making_code(objects, dropped)(*arguments)
        creating([(*RUN[:4], ("variable", 0x700)), ("function", 1, AT["twin"], None, ("variable", 0x708))])(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    run(program)
    first, second = ("Outer.run(self, value)", "twin()") if shown else ("Outer.run", "twin")
    assert comment(program, 0) == f"{first}\n[Nuitka __main__, function, line 52, name CONFIRMED]"
    assert comment(program, 1) == f"{second}\n[Nuitka __main__, function, line 60, name CONFIRMED]"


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


FUNCTION, BODY = 0x78, 0x48  # where the two kinds of objects keep the address of the code
RUN_OBJECT = (FUNCTION, 0, AT["run"], AT["Outer.run"], AT["code run"])
TICK_OBJECT = (FUNCTION, 1, AT["tick"], AT["tick"], AT["code tick"])
TICK_BODY_OBJECT = (BODY, 2, AT["tick"], AT["tick"], AT["code tick"])
GENEXPR_OBJECT = (BODY, 3, AT["genexpr"], AT["tick.genexpr"], AT["code genexpr"])
NAMES = {0: "nuitka::__main__::Outer::run", 1: "nuitka::__main__::tick", 2: "nuitka::__main__::tick__generator",
         3: "nuitka::__main__::tick::genexpr__generator"}


@pytest.mark.parametrize("calls, objects, named", [
    ([], [RUN_OBJECT, TICK_OBJECT, TICK_BODY_OBJECT], [0, 1, 2]),
    ([RUN, TICK], [TICK_BODY_OBJECT], [0, 1, 2]),  # another function than `tick` itself, so it is the body
    ([RUN], [GENEXPR_OBJECT], [0, 3]),  # no function ever has this name
    ([RUN], [TICK_BODY_OBJECT, GENEXPR_OBJECT], [0, 2, 3]),  # the same kind of object
    ([RUN], [TICK_OBJECT], [0]),  # the function or its body?
    ([RUN], [(BODY, 3, AT["genexpr"], None, AT["code genexpr"])], [0, 3]),  # one name is enough, as in a call
    ([RUN], [(BODY, 3, AT["twin"], None, AT["code genexpr"])], [0]),  # another name
    ([RUN], [(BODY, 3, AT["twin"], AT["twin"], AT["code genexpr"])], [0]),
    ([RUN], [(FUNCTION, 3, AT["inner"], AT["inner"], AT["code inner"])], [0]),  # not the qualname
])
def test_objects_that_are_filled_without_a_call(opened, calls, objects, named):  # noqa: F811
    """GCC can put the creating function into its callers. The code address, the names and the code object meet
    in one object then."""
    def more(*arguments):
        creating(calls)(*arguments)
        assembled(objects)(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    run(program)
    for number in {item[1] for item in [*calls, *objects]}:
        if number in named:
            assert name(program, number) == NAMES[number] and "name CONFIRMED" in comment(program, number)
        else:
            assert name(program, number).startswith("FUN_")


def test_two_objects_with_one_name_in_one_line(opened):  # noqa: F811
    """Such as two lambdas. They are two functions, not a function and its body."""
    objects = [RUN_OBJECT, (FUNCTION, 3, *RUN_OBJECT[2:]), TICK_OBJECT, TICK_BODY_OBJECT]
    program = opened(loading_program(CHAIN, CALLS, more=assembled(objects))[0])
    run(program)
    assert [name(program, number).partition("_140")[0] for number in (0, 1, 2)] == [NAMES[number] for number in (0, 1, 2)]
    assert name(program, 3).startswith(NAMES[0]) and "function, line 52, name CONFIRMED" in comment(program, 3)


@pytest.mark.parametrize("objects, named", [
    ([RUN_OBJECT, TICK_OBJECT], [0, 1]),
    ([RUN_OBJECT], []),  # which one of the two addresses is the code?
])
def test_helper_that_every_object_points_to(opened, objects, named):  # noqa: F811
    program = opened(loading_program(CHAIN, CALLS, more=assembled(objects, helper=4))[0])
    run(program)
    for number in [item[1] for item in objects] + [4]:
        assert name(program, number) == NAMES[number] if number in named else name(program, number).startswith("FUN_")
    assert comment(program, 4) is None


def test_known_body_leaves_no_guess_for_another_function(opened):  # noqa: F811
    """Without a call, a function with one generator and one unknown address tells its name. Here are two addresses."""
    def more(*arguments):
        creating([RUN, TICK])(*arguments)
        assembled([TICK_BODY_OBJECT])(*arguments)
        inlined([], [5])(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    run(program)
    assert name(program, 2) == NAMES[2]
    assert name(program, 5).startswith("FUN_") and comment(program, 5) is None


def test_object_of_which_only_the_code_object_is_known_is_likely(opened):  # noqa: F811
    def more(*arguments):
        creating([RUN])(*arguments)
        assembled([(BODY, 3, None, None, AT["code genexpr"])])(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    run(program)
    assert name(program, 3) == NAMES[3] and "name LIKELY" in comment(program, 3)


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


def forget(program, number):
    """Leaves the code of a function, but no function, as Ghidra does with very small ones."""
    transaction = program.startTransaction("forget")
    program.getFunctionManager().removeFunction(function(program, number).getEntryPoint())
    program.endTransaction(transaction, True)
    assert function(program, number) is None


def test_function_that_ghidra_did_not_recognize_is_created(opened):  # noqa: F811
    program = program_with(opened, RUN, TICK, TICK_BODY, ("body", 4, *TICK_BODY[2:]))
    size = function(program, 1).getBody().getNumAddresses()
    for number in (1, 2):
        forget(program, number)
    report = run(program)
    assert name(program, 1) == "nuitka::__main__::tick"
    assert name(program, 2).startswith("nuitka::__main__::tick__generator")
    assert comment(program, 1) == "tick(n)\n[Nuitka __main__, function, line 9, name CONFIRMED]"
    assert function(program, 1).getBody().getNumAddresses() == size
    assert (report.named, report.created, report.not_understood) == (4, 2, 0)
    assert "4 functions named, 2 of them created" in report.summary()


def test_creating_call_is_known_from_the_start_of_a_module(opened):  # noqa: F811
    """GCC for Linux leaves programs in which Ghidra recognizes no Python function at all."""
    program = program_with(opened, RUN, TICK, TICK_BODY)
    for number in (0, 1, 2):
        forget(program, number)
    report = run(program)
    assert [name(program, number) for number in (0, 1, 2)] == [
        "nuitka::__main__::Outer::run", "nuitka::__main__::tick", "nuitka::__main__::tick__generator"]
    assert (report.named, report.created, report.not_understood) == (3, 3, 0)


def test_one_undo_takes_back_a_created_function(opened):  # noqa: F811
    """Also if the auto analysis gets the chance to look at the new function, as in the GUI."""
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.util.task import TaskMonitor
    program = program_with(opened, RUN, TICK)
    forget(program, 1)
    before = state(program)
    assert run(program, dry_run=True).created == 0 and state(program) == before
    run(program)
    after = state(program)
    AutoAnalysisManager.getAnalysisManager(program).startAnalysis(TaskMonitor.DUMMY)
    assert state(program) == after and str(program.getUndoName()) == "Name Nuitka constants and functions"
    assert not run(program).changed and state(program) == after
    program.undo()
    assert state(program) == before


def test_function_that_ghidra_starts_at_the_padding_before_it(opened):  # noqa: F811
    """After a call that does not come back, Ghidra goes on into the padding and the next function."""
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    data = bytearray(loading_program(CHAIN, [*CALLS[:2], ("__main__", 0x100, 0)], more=creating([RUN, TICK, TICK_BODY]))[0])
    at = data.index(b"\xb8\x02\0\0\0\xc3")
    data[at - 2:at] = b"\x90\x90"
    program = opened(bytes(data))
    start, before = function(program, 2).getEntryPoint(), function(program, 2).getEntryPoint().subtract(2)
    transaction = program.startTransaction("as Ghidra does on ARM64")
    program.getFunctionManager().removeFunction(start)
    assert DisassembleCommand(before, None, True).applyTo(program) and CreateFunctionCmd(before).applyTo(program)
    program.endTransaction(transaction, True)
    found = program.getFunctionManager().getFunctionContaining(start)
    assert found.getEntryPoint() == before
    report = run(program)
    assert str(found.getName(True)) == "nuitka::__main__::tick__generator" and "CONFIRMED" in str(found.getComment())
    assert report.created == 0 and function(program, 2) is None


@pytest.mark.parametrize("creations", [
    [("function", 1, AT["tick"], None, None)],  # nothing confirms the name
    [("function", 1, AT["twin"], None, AT["code run"])],  # the code object says something else
    [TICK, ("function", 1, AT["twin"], None, AT["code twin"])],  # which of the two?
])
def test_doubt_creates_no_function(opened, creations):  # noqa: F811
    program = program_with(opened, RUN, *creations)
    forget(program, 1)
    report = run(program)
    assert function(program, 1) is None and name(program, 0).endswith("::run")
    assert (report.named, report.created, report.not_understood) == (1, 0, len(creations))


def test_other_use_of_the_address_creates_no_function(opened):  # noqa: F811
    def more(relative, code, data_rva):
        creating([RUN, TICK])(relative, code, data_rva)
        relative(b"\x48\x8d\x0d", body(1))
        code.extend(b"\x31\xd2\x45\x31\xc0")
        relative(b"\xe8", body(10))

    program = opened(loading_program(CHAIN, CALLS, more=more)[0])
    forget(program, 1)
    report = run(program)
    assert (report.named, report.created, report.not_understood) == (1, 0, 1) and function(program, 1) is None


def test_nop_at_the_start_of_a_function_is_no_padding(opened):  # noqa: F811
    """Linkers for macOS write NOP over instructions that are not needed. The program uses its address."""
    def more(relative, code, data_rva):
        creating([RUN, TICK])(relative, code, data_rva)
        relative(b"\x48\x8d\x0d", body(1))  # another use, so the name is in doubt
        code.extend(b"\x31\xd2\x45\x31\xc0")
        relative(b"\xe8", body(10))

    data = bytearray(loading_program(CHAIN, CALLS, more=more)[0])
    at = data.index(b"\xb8\x01\0\0\0\xc3")
    data[at:at + 7] = b"\x90\xb8\x01\0\0\0\xc3"
    program = opened(bytes(data))
    run(program)
    assert name(program, 1) == "nuitka::__main__::tick" and "name LIKELY" in comment(program, 1)


def test_uncertain_structure_creates_no_function(opened):  # noqa: F811
    program = opened(loading_program(CHAIN, [*CALLS, ("lost_module", 0x200, 0)], more=creating([RUN, TICK]))[0])
    forget(program, 1)
    report = run(program)
    assert report.structure == "LIKELY" and name(program, 0).endswith("::run")
    assert report.created == 0 and function(program, 1) is None


def test_code_inside_another_function_stays_there(opened):  # noqa: F811
    from ghidra.program.model.address import AddressSet
    program = program_with(opened, RUN, TICK)
    end = function(program, 1).getBody().getMaxAddress()
    forget(program, 1)
    outer = function(program, 0)
    transaction = program.startTransaction("user")
    outer.setBody(AddressSet(outer.getEntryPoint(), end))
    program.endTransaction(transaction, True)
    assert run(program).created == 0
    assert function(program, 1) is None and function(program, 0).getBody().getMaxAddress().equals(end)


def test_label_and_comment_of_the_user_stay_without_a_function(opened):  # noqa: F811
    from ghidra.program.model.listing import CommentType
    from ghidra.program.model.symbol import SourceType
    program = program_with(opened, RUN, TICK, INNER)
    places = [function(program, number).getEntryPoint() for number in (1, 3)]
    for number in (1, 3):
        forget(program, number)
    transaction = program.startTransaction("user")
    program.getSymbolTable().createLabel(places[0], "mine", SourceType.USER_DEFINED)
    program.getListing().setComment(places[1], CommentType.PLATE, "my note")
    program.endTransaction(transaction, True)
    report = run(program)
    assert function(program, 1) is None
    assert [str(s.getName()) for s in program.getSymbolTable().getSymbols(places[0])] == ["mine"]
    assert name(program, 3).endswith("::inner") and comment(program, 3) == "my note"
    assert (report.created, report.kept_functions, report.kept_comments) == (1, 1, 1)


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


def test_other_data_before_the_table_of_modules(opened):  # noqa: F811
    program = program_with(opened, RUN, entries=["__main__"], before_entries=b"\xff" * 64)
    assert run(program).status == "OK" and name(program, 0).endswith("::run")


def test_module_start_that_loads_the_constants_in_a_helper(opened):  # noqa: F811
    program = program_with(opened, RUN, entries=["__main__"], start=True)
    run(program)
    functions, base = program.getFunctionManager(), program.getImageBase()
    start = functions.getFunctionAt(base.add(0x1B00))
    assert str(start.getName(True)) == "nuitka::__main__::module_start" and "CONFIRMED" in str(start.getComment())
    assert functions.getFunctionAt(base.add(0x1000)).getComment() is None


START = -0xC0  # the entry function, counted like the numbers of the stubs


def forget_start(program):
    """The start function of a real module is not the entry point of the file, so it has no label either."""
    entry = function(program, START).getEntryPoint()
    forget(program, START)
    transaction = program.startTransaction("forget")
    for symbol in program.getSymbolTable().getSymbols(entry):
        symbol.delete()
    program.endTransaction(transaction, True)


def test_module_start_that_ghidra_did_not_recognize_is_created(opened):  # noqa: F811
    """The table of modules points to it, and its code loads the constants of the same module."""
    def more(*arguments):
        making_code([(0x700, AT["run"], AT["Outer.run"], AT["names"], 52, 3, 2)])(*arguments)
        creating([(*RUN[:4], ("variable", 0x700)), TICK])(*arguments)

    program = opened(loading_program(CHAIN, CALLS, more=more, entries=["__main__"])[0])
    size = function(program, START).getBody().getNumAddresses()
    forget_start(program)
    before = state(program)
    assert run(program, dry_run=True).created == 0 and state(program) == before
    report = run(program)
    assert name(program, START) == "nuitka::__main__::module_start" and "CONFIRMED" in comment(program, START)
    assert function(program, START).getBody().getNumAddresses() == size
    assert comment(program, 0) == "Outer.run(self, value)\n[Nuitka __main__, function, line 52, name CONFIRMED]"
    assert (report.named, report.created) == (3, 1)
    after = state(program)
    again = run(program)
    assert not again.changed and again.kept_comments == 0 and state(program) == after
    program.undo()
    assert state(program) == before


@pytest.mark.parametrize("chain, entries", [
    (CHAIN, []),  # nothing says where the function starts
    (CHAIN + block("lost_module", 1, b"n"), ["__main__"]),  # no code loads this block, so nothing is certain
])
def test_doubt_creates_no_module_start(opened, chain, entries):  # noqa: F811
    program = opened(loading_program(chain, CALLS, more=creating([RUN, TICK]), entries=entries)[0])
    forget_start(program)
    report = run(program)
    assert report.created == 0 and function(program, START) is None and name(program, 0).endswith("::run")


def test_table_that_points_to_other_code_creates_no_module_start(opened):  # noqa: F811
    """The code there does not load the constants itself."""
    program = program_with(opened, RUN, entries=["__main__"], start=True)
    other = (0x1B00 - 0x1C00) // 16
    forget(program, other)
    forget_start(program)
    assert run(program).created == 0 and function(program, other) is None and function(program, START) is None


def test_search_for_one_module_start_keeps_the_others():
    """The words after an entry of the table belong to the next modules."""
    from types import SimpleNamespace
    from nuitka_labels.functions import FunctionFinder

    class Body(set):
        contains = set.__contains__

    finder = FunctionFinder.__new__(FunctionFinder)
    finder.unrecognized, known = {}, []
    finder.flow = SimpleNamespace(address=lambda value: value, add_functions=lambda bodies: known.extend(bodies.items()))
    finder.loader = SimpleNamespace(strings={b"first": ["first"], b"second": ["second"]})
    finder._table_words = lambda text: [(0, 1, 0x1000)]
    finder._is_unrecognized = lambda entry: finder.unrecognized.setdefault(entry, Body(["call of first"])) is not None
    call = lambda name: SimpleNamespace(getAddress=lambda: name)
    assert finder._unrecognized_start(b"first", call("call of first")) == 0x1000
    assert finder._unrecognized_start(b"second", call("call of second")) is None
    assert list(finder.unrecognized) == [0x1000] == [entry for entry, _ in known]


def test_entry_of_another_module_is_not_read(opened):  # noqa: F811
    """The entries of the table stand one after the other, so the next start function is near, too."""
    from types import SimpleNamespace
    from nuitka_labels.functions import FunctionFinder
    finder = FunctionFinder.__new__(FunctionFinder)
    finder.entries, finder.listing = {}, SimpleNamespace(getInstructionAt=lambda place: None)
    finder.references = SimpleNamespace(getReferencesTo=lambda text: [SimpleNamespace(getFromAddress=lambda: 0)])
    finder._word = lambda place, number: {1: 0x5000, 5: 0x1000}.get(number, 0)
    assert finder._entry_points_to("name", {0x1000: "start of the next module"}) is None
    assert finder._entry_points_to("name", {0x5000: "start"}) == 0x5000


WINDOWS, LINUX, ARM = (0x20, 0x28, 0x30, 0x38), (0, 8, 0x10, 0x18), ("x6", "x7", 0, 8)


@pytest.mark.parametrize("places, sizes, expected", [
    (WINDOWS, ["qword", "dword", "dword", "dword"], WINDOWS[1:]),
    (WINDOWS, ["dword"], WINDOWS[:1]),
    (WINDOWS, ["qword", "dword", "dword"], ()),  # is the second number kwonly or posonly?
    (WINDOWS, None, WINDOWS[1:]),
    (ARM, ["qword", "dword", "dword", "dword"], ARM[1:]),
    (ARM, ["dword"], ARM[:1]),
    (ARM, ["dword", None, "qword"], ()),  # something else on the stack
    (ARM, None, ()),
    (LINUX, ["push"] * 4, LINUX[1:]),
    (LINUX, ["push"], LINUX[:1]),
    (LINUX, ["push"] * 2, ()),  # PUSH does not show the size, so it is not clear what is left out
    (LINUX, ["push"] * 3, ()),
    (LINUX, ["qword", "dword", "dword", "dword"], LINUX[1:]),
    (LINUX, ["push", "dword", "push", "push"], ()),
    (LINUX, None, ()),
])
def test_places_of_the_numbers_of_a_code_object(opened, places, sizes, expected):  # noqa: F811
    from types import SimpleNamespace
    from nuitka_labels.functions import FunctionFinder
    finder = FunctionFinder.__new__(FunctionFinder)
    finder.places = (None,) * 6 + places
    finder.flow = SimpleNamespace(writes_all=places is WINDOWS, stored=lambda call: None if sizes is None else {
        place: size for place, size in zip(places, sizes) if size})
    assert finder._places_of_counts(None) == expected


@pytest.mark.parametrize("modules, expected", [((b"mod", b"mod"), ["mod"]), ((b"mod", b"other"), [])])
def test_module_start_that_loads_the_constants_itself_and_in_a_helper(modules, expected):
    """GCC does both in one function. It must be in the plan once, and not at all with two names."""
    from types import SimpleNamespace
    from nuitka_labels.functions import FunctionFinder

    class Place(int):
        getOffset = int.__int__

    start, helper = Place(0x1000), Place(0x2000)
    finder = FunctionFinder.__new__(FunctionFinder)
    finder.starts = {start: {modules[0]}, helper: {modules[1]}}
    finder.homes = {start: modules[0].decode(), helper: modules[1].decode()}
    finder.used, finder.unrecognized, finder.entries, finder.certain = {}, {start: "code"}, {}, True
    finder.loader = SimpleNamespace(strings={name: [name] for name in modules})
    kind = SimpleNamespace(isCall=lambda: True)
    finder.references = SimpleNamespace(getReferencesTo=lambda place: [SimpleNamespace(
        getFromAddress=lambda: "in start", getReferenceType=lambda: kind)] if place == helper else [])
    finder.listing = SimpleNamespace(getInstructionAt=lambda place: place)
    finder._function_start = lambda instruction: start
    finder._table_words = lambda text: [(0, 1, 0x1000)]
    assert [(item.address, item.module) for item in finder._module_starts()] == [(start, module) for module in expected]


def test_module_start_needs_the_table_of_modules(opened):  # noqa: F811
    program = program_with(opened, RUN)
    run(program)
    entry = program.getFunctionManager().getFunctionAt(program.getImageBase().add(0x1000))
    assert entry.getComment() is None or "module start" not in str(entry.getComment())


@pytest.mark.parametrize("name", ["s03_async-nuitka-2.8.10-msvc", "s03_async-nuitka-2.8.10-mingw64",
                                  "s01_class-nuitka-4.4.4-mingw64", "s11_versions-nuitka-4.4.4-msvc-py3.13.17",
                                  "s01_class-nuitka-2.8.10-linux-x86_64", "s01_class-nuitka-2.8.10-linux-arm64-lto",
                                  "s03_async-nuitka-2.8.10-macos-arm64", "s03_async-nuitka-4.4.4-macos-x86_64"])
def test_real_build_against_its_symbols(tmp_path, name):  # noqa: F811
    from measure_functions import compare, measure
    if not (ARTIFACTS / name).is_dir():
        pytest.skip("needs the build artifacts")
    _, found, places, _, _, _ = measure(ARTIFACTS / name, tmp_path)
    total, right, shared, wrong, missing = compare(found, places)
    assert (wrong, missing) == ([], [])
    assert sum(right.values()) == sum(total.values()) - sum(shared.values()) > 10
