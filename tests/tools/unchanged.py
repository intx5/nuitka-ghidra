"""Check that programs which were not made with Nuitka stay exactly as they are.

GHIDRA_INSTALL_DIR=... python tests/tools/unchanged.py PROJECT_FOLDER PROGRAM...
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "ghidra"), str(ROOT / "tests" / "tools")]

import ghidra_env  # noqa: E402

if __name__ == "__main__":
    ghidra_env.start()
    from nuitka_labels.program import label_program
    bad = False
    for number, path in enumerate(map(Path, sys.argv[2:])):
        with ghidra_env.analyzed(path.resolve(), Path(sys.argv[1]).resolve(), f"unchanged{number}") as (_, program):
            before, change = ghidra_env.state(program), program.getModificationNumber()
            report = label_program(program)
            same = ghidra_env.state(program) == before and program.getModificationNumber() == change
        print(f"{'same' if same else 'CHANGED':8}{report.status:20}{path.name} ("
              f"{len(before[0])} symbols compared)", flush=True)
        bad |= not same or report.changed
    sys.exit(bad)
