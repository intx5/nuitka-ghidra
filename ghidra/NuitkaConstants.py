# Labels the constants of a program that was compiled with Nuitka.
#
# Every constant slot gets a short name in the namespace of its module, and its full value
# as a repeatable comment. The program is never run. Your own names and comments stay, and
# one Undo takes everything back. Run the auto analysis first.
#
# Without arguments, the script shows what it found and asks before it changes anything.
# Arguments for headless use: "apply" or "dry-run".
#
# @category Nuitka
# @menupath Tools.Nuitka.Label constants
# @runtime PyGhidra

import sys
from pathlib import Path

_here = Path(str(getSourceFile().getAbsolutePath())).parent
for _folder in (_here, _here.parent / "core"):
    if str(_folder) not in sys.path:
        sys.path.insert(0, str(_folder))

from nuitka_labels.program import make_plan, write_plan


def main():
    if currentProgram is None:
        print("Open a program first.")
        return
    arguments = [str(argument) for argument in getScriptArgs()]
    if arguments not in ([], ["apply"], ["dry-run"]):
        print('Unknown arguments. Use "apply" or "dry-run".')
        return
    report = make_plan(currentProgram, monitor)
    for slot in report.slots[:20]:
        print(f"{slot.address} {slot.namespace}::{slot.label}")
    if len(report.slots) > 20:
        print(f"... and {len(report.slots) - 20} more")
    if arguments == ["dry-run"]:
        print("Dry run, nothing was changed.")
    elif report.slots:
        warning = "" if report.status == "OK" else f"{report.status} RESULT: some constants may be missing or damaged.\n\n"
        question = (f"{warning}{len(report.slots)} constants in {len(report.tables)} modules, structure "
                    f"{report.structure}, integrity {report.integrity}.\n\nLabel them?")
        if arguments == ["apply"] or not isRunningHeadless() and askYesNo("Nuitka constants", question):
            write_plan(currentProgram, report, monitor)
    print(report.summary())
    if report.status != "OK" and not isRunningHeadless():
        popup(report.summary()[:2000])


main()
