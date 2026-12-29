# Labels for constants in Ghidra

`NuitkaConstants.py` names every constant of a Nuitka program where the program keeps it:

```c
FUN_1400016d0(DAT_1400ad828, DAT_1400aad48);                       // before
FUN_1400016d0(DAT_1400ad828, nuitka::__main__::str_render);        // after
```

Each slot gets a short label in the namespace of its module (`nuitka::shared` for the constants
that all modules share) and a repeatable comment with the full value:

```
(1, 'text', None)
[Nuitka pkg.module #12: tuple, structure CONFIRMED, integrity UNCHECKED]
```

It never runs the program and needs no symbols. Function names are not restored yet.

## Use

1. Start Ghidra with `support/pyghidraRun`. PyGhidra is part of Ghidra 12.
2. Open the program and let the auto analysis finish.
3. Add this folder in the Script Manager, keep `core/` next to it, and run `NuitkaConstants.py`.
4. The script shows what it found and asks before it changes anything.

Without the GUI, give the script the argument `dry-run` or `apply`.

## What it promises

- One transaction: a single Undo takes everything back. An error leaves nothing behind.
- Names and comments that are already there always stay. The summary counts them.
- A second run changes nothing.
- Programs that were not made with Nuitka, onefile programs and unclear versions are not changed.
- A damaged file is labeled as far as it could be read. Every comment then starts with
  `PARTIAL RESULT`, warning bookmarks (category `Nuitka`) mark the damage, the program information
  shows it, and the script says so.
- Constants may be hostile. Labels contain only ASCII letters, digits and `_`. Comments escape
  control and direction characters and cannot contain Ghidra's clickable annotations: `{@` is
  written as `{\x40`. Values are cut at 1,000 characters; the JSON output of `core/` has them all.

## How the tables are found

Every module calls one function with its name and the address of its table. The script finds the
calls through the references to the module names. All calls must go to the same function. Slot
number *n* is at `table + 8 * n`.

A table is only used if its address is certain: the code shows it on the only path to the call,
or it is the only value that the function ever gives to that register. The table must be aligned,
lie in writable data of the program and not overlap another one, and all calls for one module must
agree. Otherwise its constants get no label, and the summary says why.

`structure` is `CONFIRMED` if the blob was read without a problem and the calls name exactly the
modules that the blob contains. `integrity` is a separate question: only a checksum can show that
no value was changed, and there is none since Nuitka 4.1.

## Measured

Ghidra 12.2 with default analysis, Python 3.12. The script got the program without symbols; its
labels were then compared with the table addresses in the PDB (MSVC) or DWARF data (MinGW64) of the
same build, and the values with Nuitka's own `.const` files.

| Builds | Slots | Labeled correctly | Wrong labels |
|---|---|---|---|
| MSVC, 8 samples, Nuitka 2.8.10 | 4,538 | 4,538 | 0 |
| MSVC, 8 samples, Nuitka 4.4.4 | 4,566 | 4,566 | 0 |
| MinGW64, 2 samples, Nuitka 2.8.10 | 895 | 895 | 0 |
| MinGW64, 2 samples, Nuitka 4.4.4 | 940 | 940 | 0 |

`s08_thirdparty` (MSVC) and `s06_nested` (MinGW64) were held out while the rules were written.
Two normal MSVC builds without any symbols were labeled completely, too. They have no symbols of
their own, so they were compared with the build that has them.

Seven ordinary programs (five from Wine, two launchers from pip) stayed exactly as they were.

The largest sample (6.4 MB) takes about half a second for the script. Ghidra's own analysis
of the same file took 31 seconds. The samples are small; no large real program was measured.

## Tests

The tests need a Python with PyGhidra and pytest, and are skipped otherwise:

```bash
GHIDRA_INSTALL_DIR=/opt/ghidra python -m pytest tests/test_ghidra.py
```

`tests/tools/measure_ghidra.py` makes the table above, `tests/tools/unchanged.py` compares a
program before and after.
