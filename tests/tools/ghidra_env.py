"""Start Ghidra for tests, away from the user's own settings and projects."""

import contextlib
import os
import tempfile


def start(memory="2g"):
    import pyghidra
    if pyghidra.started():
        return
    from pyghidra.launcher import HeadlessPyGhidraLauncher
    folder = os.environ.get("NUITKA_GHIDRA_TEST_DIR") or tempfile.mkdtemp(prefix="nuitka-ghidra-")
    launcher = HeadlessPyGhidraLauncher()
    launcher.add_vmargs(*(f"-Dapplication.{kind}dir={folder}/{kind}" for kind in ("settings", "cache", "temp")),
                        f"-Xmx{memory}")
    launcher.start()


@contextlib.contextmanager
def analyzed(path, folder, name="p"):
    """The analyzed program in a project under `folder`, made on first use.

    Yields (project, program). No transaction is open, so undo works as in the GUI.
    """
    import pyghidra
    from java.lang import Object

    project = pyghidra.open_project(str(folder), name, create=True)
    try:
        monitor = pyghidra.task_monitor()
        if project.getProjectData().getFile(f"/{path.name}") is None:
            with pyghidra.program_loader().project(project).source(str(path)).name(path.name).load() as loaded:
                loaded.save(monitor)
            program, consumer = pyghidra.consume_program(project, f"/{path.name}", Object())
            try:
                pyghidra.analyze(program)
                program.save("analyzed", monitor)
            finally:
                program.release(consumer)
        with pyghidra.program_context(project, f"/{path.name}") as program:
            yield project, program
    finally:
        project.close()


def state(program):
    """Everything the script could touch, for comparing before and after."""
    from ghidra.program.model.listing import CommentType
    listing = program.getListing()
    symbols = sorted((str(s.getAddress()), str(s.getName(True)), str(s.getSource()))
                     for s in program.getSymbolTable().getAllSymbols(True))
    comments = [(str(address), str(kind), str(listing.getComment(kind, address))) for kind in CommentType.values()
                for address in listing.getCommentAddressIterator(kind, program.getMemory(), True)]
    marks = sorted((str(b.getAddress()), str(b.getTypeString()), str(b.getCategory()), str(b.getComment()))
                   for b in program.getBookmarkManager().getBookmarksIterator())
    options = program.getOptions("Program Information")
    values = sorted((str(n), str(options.getValueAsString(n))) for n in options.getOptionNames())
    data = [(str(d.getAddress()), str(d.getDataType().getName())) for d in listing.getDefinedData(True)]
    functions = [(str(f.getEntryPoint()), str(f.getPrototypeString(True, True)), str(f.getName(True)))
                 for f in program.getFunctionManager().getFunctions(True)]
    return symbols, comments, marks, values, data, functions
