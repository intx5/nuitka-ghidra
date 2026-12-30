# Changelog

## 0.1.0 (not released yet)

First version, for Windows x86-64 programs made with Nuitka 2.8.10 or 4.4.4 and
Python 3.11, 3.12 or 3.13.

- `core/`: reads the constants of a program and writes them as JSON. Standard library only.
- `ghidra/`: labels the constants, names functions, methods, generators and coroutines, lists the
  modules by their likely origin, and bookmarks URLs, IP addresses, file paths and registry keys.
- Every name is marked `CONFIRMED` or `LIKELY`. Existing names and comments always stay, and one Undo
  takes everything back.
- Onefile programs are recognized. They must be extracted with another tool first.
