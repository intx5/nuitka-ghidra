"""Name the functions of real builds in Ghidra and compare them with the symbols.

GHIDRA_INSTALL_DIR=... python tests/tools/measure_functions.py PROJECT_FOLDER ARTIFACT_FOLDER...

Ghidra only sees the program without symbols. Names are read back from the program.
"""

import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "ghidra"), str(ROOT / "tests" / "tools")]

import function_truth  # noqa: E402
import artifact  # noqa: E402
import ghidra_env  # noqa: E402
import truth  # noqa: E402

KINDS = ("function", "method", "generator", "coroutine", "asyncgen", "module")
_NOTE = re.compile(r"\n\[Nuitka (.*?), .*?(CONFIRMED|LIKELY|SHARED|no name used)", re.S)


def module_starts(folder, modules):
    """module -> RVA of its start function"""
    found = {}
    for name, places in truth.addresses(folder).items():
        if match := re.match(r"module_?code_(.+)$", name):
            for module in modules:
                spelled = {re.sub(r"[^A-Za-z0-9_]", lambda c: f"$${ord(c[0])}$" if long else "$" if c[0] == "." else f"$${ord(c[0])}$", module)
                           for long in (True, False)}
                if match[1] in spelled:
                    found[module] = next(iter(places))[0]
    return found


def expected(folder):
    """RVA -> {(kind, module, qualname)}"""
    real, without_code = function_truth.functions(folder)
    places = defaultdict(set)
    for item in real:
        for rva in item.addresses:
            places[rva].add((item.kind, item.module, item.qualname))
    modules = [path.name[len("module."):-2] for path in (folder / "truth" / "build").glob("module.*.c")]
    for module, rva in module_starts(folder, modules).items():
        places[rva].add(("module", module, module))
    return places, without_code, len(modules)


def names_in(program):
    """RVA -> (name, first line of the comment, module, certainty) for all functions that we touched"""
    found = {}
    for function in program.getFunctionManager().getFunctions(True):
        text = function.getComment()
        match = text and _NOTE.search(str(text))
        name = str(function.getName(True))
        if match or name.startswith("nuitka::"):
            lines = str(text).split("\n")
            # Ghidra lets some functions start at the padding before them, which nothing in the program points to.
            start = function.getEntryPoint()
            if not any(not item.getReferenceType().isFlow() for item in program.getReferenceManager().getReferencesTo(start)):
                while str(program.getListing().getInstructionAt(start).getMnemonicString()).lower() == "nop":
                    start = program.getListing().getInstructionAt(start).getNext().getAddress()
            found[start.subtract(program.getImageBase())] = (
                name if name.startswith("nuitka::") else "", lines[0], match and match[1], match and match[2])
    return found


def measure(folder, projects):
    from nuitka_labels.program import make_plan, write_plan
    exe = artifact.test_file(folder)
    named = projects / folder.name / f"{folder.name}.exe"
    if not named.exists():
        named.parent.mkdir(parents=True)
        named.write_bytes(exe.read_bytes())
    start = time.monotonic()
    with ghidra_env.analyzed(named, named.parent) as (_, program):
        times = [time.monotonic() - start]
        start = time.monotonic()
        report = make_plan(program)
        times.append(time.monotonic() - start)
        start = time.monotonic()
        write_plan(program, report)
        times.append(time.monotonic() - start)
        found = names_in(program)
    folder = folder.with_name(folder.name.removesuffix("-plain"))
    return report, found, *expected(folder), times


def compare(found, places):
    """Counts per kind, and everything that is wrong or missing."""
    total, right, shared, wrong, missing = Counter(), Counter(), Counter(), [], []
    for rva, real in places.items():
        kinds = sorted(kind for kind, _, _ in real)
        total.update(kinds)
        name, line, module, certainty = found.get(rva, ("", "", None, None))
        if len(real) > 1:
            shared.update(kinds)
            if name or certainty != "SHARED":
                wrong.append((hex(rva), "is shared", certainty, name, sorted(real)))
            continue
        (kind, real_module, qualname), = real
        shown = line.removeprefix("module ") if kind == "module" else line.partition("(")[0]
        last = "module_start" if kind == "module" else qualname.rpartition(".")[2].strip("<>")
        if not name:
            missing.append((hex(rva), kind, real_module, qualname, certainty))
        elif module == real_module and shown == qualname and (not last.isascii() or name.rpartition("::")[2].startswith(last)):
            right[kind, certainty] += 1
        else:
            wrong.append((hex(rva), certainty, name, sorted(real)))
    wrong += [(hex(rva), "no Python function here", *item) for rva, item in found.items() if item[0] and rva not in places]
    return total, right, shared, wrong, missing


def main(projects, folders):
    ghidra_env.start()
    bad = False
    for folder in map(Path, folders):
        report, found, places, without_code, modules, times = measure(folder, Path(projects).resolve())
        total, right, shared, wrong, missing = compare(found, places)
        done = Counter()
        for (kind, _), count in right.items():
            done[kind] += count
        likely = sum(count for (_, certainty), count in right.items() if certainty != "CONFIRMED")
        print(f"{folder.name:38} {report.status} " + " ".join(f"{k} {done[k]}/{total[k]}" for k in KINDS if total[k])
              + f" | likely {likely} shared {sum(shared.values())} wrong {len(wrong)} missing {len(missing)} without code "
              f"{len(report.without_code)}/{len(without_code)} modules {modules} not understood {report.not_understood}"
              f" | import+analysis {times[0]:.1f}s plan {times[1]:.1f}s write {times[2]:.1f}s", flush=True)
        for text, items in (("wrong", wrong), ("missing", missing)):
            for item in items[:6]:
                print(f"   {text}:", item)
        bad |= bool(wrong)
    return bad


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
