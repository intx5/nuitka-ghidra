# Decodes a program that was compiled with Nuitka. Start it with NuitkaGhidra.java, which
# also works, and says what to do, if Ghidra runs without PyGhidra.
#
# Constants get a short name and their full value as a comment, compiled functions get their
# Python name, and URLs, IP addresses, paths and registry keys get a bookmark. The program is
# never run. Your own names and comments stay, and one Undo takes everything back. Run the
# auto analysis first.
#
# Without arguments, the script shows what it found and asks before it changes anything.
# Arguments for headless use: "apply" or "dry-run".
#
# @category Nuitka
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
        print(f"... and {len(report.slots) - 20} more constants")
    for function in report.functions[:20]:
        print(f"{function.address} {'::'.join(function.path) if function.name else 'no name'} {function.certainty}")
    if len(report.functions) > 20:
        print(f"... and {len(report.functions) - 20} more functions")
    if arguments == ["dry-run"]:
        print("Dry run, nothing was changed.")
    elif report.slots:
        warning = "" if report.status == "OK" else f"{report.status} RESULT: some constants may be missing or damaged.\n\n"
        named = sum(bool(function.name) for function in report.functions)
        missing = sum(function.body is not None for function in report.functions)
        create = (f" and create {missing} function{'s' if missing > 1 else ''} that Ghidra did not recognize"
                  if missing else "")
        question = (f"{warning}{len(report.slots)} constants, {named} functions and {len(report.indicators)} URLs, addresses, "
                    f"paths and registry keys in {len(report.tables)} modules, structure {report.structure}, integrity "
                    f"{report.integrity}.\n\nWrite names, comments and bookmarks{create}?")
        if arguments == ["apply"] or not isRunningHeadless() and askYesNo("Nuitka", question):
            write_plan(currentProgram, report, monitor)
    print(report.summary())
    if report.status != "OK" and not isRunningHeadless():
        popup(report.summary()[:2000])


main()
