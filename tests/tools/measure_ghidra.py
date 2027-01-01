"""Label real builds in Ghidra and compare every label with the symbols of the build.

GHIDRA_INSTALL_DIR=... python tests/tools/measure_ghidra.py PROJECT_FOLDER ARTIFACT_FOLDER...

Ghidra only sees the program without symbols. The analyzed programs stay in
PROJECT_FOLDER, so a second run is fast. The labels are read back from the program.
"""

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "ghidra"), str(ROOT / "tests" / "tools")]

import consttruth  # noqa: E402
import artifact  # noqa: E402
import ghidra_env  # noqa: E402
import slot_truth  # noqa: E402


def our_labels(program):
    """RVA -> (label, comment) for the constants in the namespace "nuitka"."""
    from ghidra.program.model.listing import CommentType
    from ghidra.program.model.symbol import SymbolType
    found = {}
    for symbol in program.getSymbolTable().getAllSymbols(False):
        path = [str(part) for part in symbol.getPath()]
        if path[0] == "nuitka" and len(path) == 3 and symbol.getSymbolType() == SymbolType.LABEL:
            address = symbol.getAddress()
            text = program.getListing().getComment(CommentType.REPEATABLE, address)
            found[address.subtract(program.getImageBase())] = ("::".join(path), str(text))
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
        labels = our_labels(program)
        program.undo() if report.changed else None
        left = our_labels(program)

    # A normal build has no symbols; the one with symbols has the same code and addresses.
    folder = folder.with_name(folder.name.removesuffix("-plain"))
    truth = consttruth.constants(folder / "truth" / "build")
    tables = slot_truth.tables(folder)
    read = {block["name"]: block["constants"] for block in report.result["blocks"]}
    slots = {tables[name] + 8 * index: (name, index, value)
             for name, values in truth.items() if name in tables for index, value in enumerate(values)}
    no_table = {name: len(values) for name, values in truth.items() if name not in tables}
    wrong = []
    for rva, (label, text) in labels.items():
        name, index, value = slots.get(rva, (None, None, None))
        place = re.search(r"\n\[Nuitka (.*) #(\d+): [a-z_]+, structure", text)
        if name is None or not place or (place[1], int(place[2])) != (name or "shared", index) \
                or consttruth.comparable(read[name][index]["value"]) != consttruth.comparable(value):
            wrong.append((hex(rva), label, name, index))
    return report, slots, labels, wrong, no_table, times, left


def main(projects, folders):
    ghidra_env.start()
    bad = False
    for folder in map(Path, folders):
        report, slots, labels, wrong, no_table, times, left = measure(folder, Path(projects).resolve())
        print(f"{folder.name:38} {report.status} {report.structure}/{report.integrity} "
              f"labeled {len(labels)}/{len(slots)} wrong {len(wrong)} tables {len(report.tables)} "
              f"no static table {no_table} | import+analysis {times[0]:.1f}s plan {times[1]:.1f}s write {times[2]:.1f}s"
              f"{' UNDO LEFT LABELS' if left else ''}", flush=True)
        for item in wrong[:5]:
            print("   wrong:", item)
        for skipped in report.skipped:
            print(f"   not labeled: {skipped.module!r}: {skipped.reason}")
        for problem in report.problems[:5]:
            print("   problem:", problem)
        if not report.slots:
            print("  ", report.message)
        bad |= bool(wrong or left or len(labels) != len(slots))
    return bad


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
