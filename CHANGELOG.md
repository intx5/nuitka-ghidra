# Changelog

## Unreleased

- Programs for Linux (ELF) and macOS (Mach-O) are supported, each for x86-64 and ARM64. The small samples have no wrong
  name, and HTTPie for Linux x86-64 is named completely. Programs made with Apple's own tools were not tried.
- Functions whose creating call the compiler left out are named from the object that the program fills for them.
- Onefile programs for Linux and macOS cannot be extracted yet.

## 0.1.2 (2026-12-31)

- Programs made with MinGW64: in our first one with coroutines, 0.1.1 named only 3 of 30 functions with Nuitka
  2.8.10 and stopped with an error with 4.4.4. Both programs are now named completely.
- Compiled functions and module starts that Ghidra did not recognize as functions are now created and named, if the
  name is `CONFIRMED`. The question before changes and the summary say how many. One Undo removes them, too.
- Onefile programs of Nuitka 2.8.10 and 4.4.4 can be extracted without running them:
  `python -m nuitka_constants.onefile program.exe -o NEW_FOLDER`. This needs Python 3.14 or the package
  `zstandard`.

## 0.1.1 (2026-12-30)

Only the documents changed. The code is the same as in 0.1.0.

- Ghidra's GUI was tried by hand with one sample program: the menu entry, answering No to the question before
  changes, keeping an existing name, Undo and the message for a Ghidra without PyGhidra worked. The documents
  of 0.1.0 say that the GUI was not tested.
- README.md starts with the main result and two pictures, links to the releases and names the menu entry.
- The commands for onefile programs moved to `docs/ONEFILE.md`, which is part of the zip.

## 0.1.0 (2026-12-30)

First version, for Windows x86-64 programs made with Nuitka 2.8.10 or 4.4.4 and
Python 3.11, 3.12 or 3.13.

- `core/`: reads the constants of a program and writes them as JSON. Standard library only.
- `ghidra/`: labels the constants, names functions, methods, generators and coroutines, lists the
  modules by their likely origin, and bookmarks URLs, IP addresses, file paths and registry keys.
- Every name is marked `CONFIRMED` or `LIKELY`. Existing names and comments always stay, and one Undo
  takes everything back.
- Onefile programs are recognized. They must be extracted with another tool first.
