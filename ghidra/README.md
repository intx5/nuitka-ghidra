# Names, constants and modules in Ghidra

`NuitkaGhidra.java` names the constants and the compiled functions of a Nuitka program:

```c
longlong FUN_14000db80(...)                                        // before
  plVar7 = (longlong *)FUN_140009160(DAT_140548e10,DAT_140546708);

longlong nuitka::shopapp.report::render(...)                       // after
  plVar7 = (longlong *)FUN_140009160(DAT_140548e10,str_tabulate);
```

## Constants

Each slot gets a short label in the namespace of its module (`nuitka::shared` for the constants
that all modules share) and a repeatable comment with the full value:

```
(1, 'text', None)
[Nuitka pkg.module #12: tuple, structure CONFIRMED, integrity UNCHECKED]
```

The script never runs the program and needs no symbols.

## Functions

| Python | Name in Ghidra |
|---|---|
| function `run` in module `app` | `nuitka::app::run` |
| method `Shop.run` | `nuitka::app::Shop::run` |
| `inner` defined in `run` | `nuitka::app::run::inner` |
| code of a generator `run` | `nuitka::app::run__generator`, also `__coroutine` and `__async_generator` |
| code that runs when `app` is imported | `nuitka::app::module_start` |

The comment of the function has its Python signature, its line and how certain the name is. The
signature in Ghidra is not changed, because compiled functions get their arguments in an array.

- `CONFIRMED`: the call that creates the function and the code object, which is stored apart from
  it, give the same name. If the compiler left out this call, the program fills the object of the function itself. Then
  the name in this object and the code object must be the same. For a module start: the program's table of modules
  lists this function.
- `LIKELY`: only one of the two is known, the address is also used in a way that is not
  understood, or the constants are damaged.
- `SHARED`: the linker merged functions with the same code. No name would be right, so the function
  keeps its old one and the comment lists all candidates.
- If the two names differ, the function keeps its old name and the comment says so.

Functions that only return a constant have no code of their own. The summary counts them.

Ghidra does not recognize some functions, such as very small ones and the start functions of some modules. In some
Linux programs, it recognizes no Python function at all. The script creates such a function if its name is `CONFIRMED`
and its code belongs to no other function. If you put a label there, it leaves the place alone.

In Linux programs, Ghidra sometimes lets a function start a few `nop` instructions too early, in the padding before it.
It gets its name there. If Ghidra joined it with other code before it, it gets none.

## Modules

The summary lists every module as `USER_CANDIDATE`, `KNOWN_LIBRARY` or `STDLIB`, also those that
are stored as bytecode. **This rests on the name only, and a name is no evidence:** a hostile
program can call its own module `requests`. Use the classes to decide where to look first, never to
decide that something is harmless. No module is left out. An unknown library is a `USER_CANDIDATE`.

## Bookmarks

URLs, IP addresses, file paths and registry keys in the constants get a bookmark (type `Info`),
for example in the category `Nuitka URL`. The categories of library modules end in `(library)`. The
summary shows `__main__` and the other user candidates first. Both show the addresses defanged:
`hxxp[://]host[.]example`. The comments of the constants have the unchanged value, as text only.
Nothing is ever contacted. A version number such as `1.2.3.4` looks like an IP address and is
listed as one. Text that the program puts together or decrypts at run time is not found.

## Use

1. Start Ghidra with `support/pyghidraRun`. PyGhidra is part of Ghidra 12.2,
   which needs JDK 25 or newer. Do not start it from the
   folder of this repository: Python could take the folder `ghidra` for Ghidra's own package.
2. Open the program and let the auto analysis finish.
3. Add this folder in the Script Manager, keep `core/` next to it, and run `NuitkaGhidra.java`
   (or `Tools > Nuitka > Analyze` after ticking "In Tool").
4. The script shows what it found and asks before it changes anything.

`NuitkaGhidra.java` starts `NuitkaAnalysis.py`, which does the work. If Ghidra runs without
PyGhidra, it changes nothing and explains how to start Ghidra with it.

Without the GUI, give the script the argument `dry-run` or `apply`.

All numbers below come from runs without the GUI. In the GUI it was tried by hand with one sample program:
the menu entry, answering No, keeping an existing name, Undo and the message without PyGhidra worked.
With a second one, a function that Ghidra did not recognize was created, and one Undo took it back.

## What it promises

- One transaction: a single Undo takes everything back. An error leaves nothing behind.
- Names, comments and bookmarks that are already there always stay. The summary counts them.
- A second run changes nothing.
- Programs that were not made with Nuitka, onefile programs, unclear versions and programs for other processors or
  systems are not changed.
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
lie in writable data of the program and not overlap another one. If several calls load one module, those that show
their table must agree. Otherwise its constants get no label, and the summary says why.

`structure` is `CONFIRMED` if the blob was read without a problem and the calls name exactly the
modules that the blob contains. `integrity` is a separate question: only a checksum can show that
no value was changed, and there is none since Nuitka 4.1.

## Measured

Functions that have code of their own, by kind. "Not named" are only merged (`SHARED`) functions,
which have one address for two names.

| | function | method | generator | coroutine | async generator | module start | wrong |
|---|---|---|---|---|---|---|---|
| MSVC, 8 samples, 2.8.10 | 111/113 | 19/21 | 12/12 | 8/8 | 2/2 | 15/15 | 0 |
| MSVC, 8 samples, 4.4.4 | 112/114 | 19/21 | 12/12 | 8/8 | 2/2 | 16/16 | 0 |
| MinGW64, 3 samples, 2.8.10 | 18/18 | 13/13 | 3/3 | 8/8 | 2/2 | 6/6 | 0 |
| MinGW64, 3 samples, 4.4.4 | 19/19 | 13/13 | 3/3 | 8/8 | 2/2 | 7/7 | 0 |

`s03_async` uses multiprocessing, so Nuitka compiled its main module twice, under two names and at
different addresses. Its 4 coroutines and 1 async generator therefore count twice.

All names are `CONFIRMED`, except the generator of `s06_nested` with MinGW64, which is `LIKELY`. The rules were
corrected after a first look at the held-out samples: at first both MinGW64 generators and the start
of the module `tabulate` in `s08_thirdparty` had no name.

`s03_async` was built with MinGW64 on 2026-12-31, after all other rules were finished. The first result was bad: with
2.8.10 only 3 of 30 functions got a name, all of them module starts, and with 4.4.4 the script stopped with an
error and changed nothing. No name was wrong. The causes:

- GCC leaves out arguments that are the same in all calls, so the others move to other places.
- Ghidra did not recognize the start functions of some modules. Only the table of modules points to them.
- A number in the data after the table of modules was too large for an address. This stopped the script.

The rules were corrected on these two programs, so the table shows no independent test for them. How GCC leaves
out arguments was seen in this sample only. If it is not clear which arguments are left, the comment shows
no parameters. In a program in which no function has normal parameters but some have keyword-only ones, the shown
parameters could be wrong; the name is not affected.

### Python 3.11 and 3.13

The rows above contain Python 3.12. `s11_versions` joins the samples `s01` to `s09` in one program. It was
built once with Python 3.11.9 and once with 3.13.17, both with MSVC, after the rules were finished. Both
Python versions gave the same numbers of functions.

| | function | method | generator | coroutine | async generator | module start | wrong | constants, 3.11 | constants, 3.13 |
|---|---|---|---|---|---|---|---|---|---|
| 2.8.10 | 114/116 | 17/19 | 11/11 | 4/4 | 1/1 | 17/17 | 0 | 1,797/1,797 | 1,815/1,815 |
| 4.4.4 | 115/117 | 17/19 | 11/11 | 4/4 | 1/1 | 18/18 | 0 | 1,634/1,634 | 1,677/1,677 |

In each program one name is `LIKELY`, and four functions have none because they are merged.
`s09_tags.type_of_none` is so small that Ghidra did not recognize it as a function, so the script created
it. The first measurement was made before the script could do that, and this function had no name.

### A larger program

HTTPie 3.2.4 with its libraries, 235 compiled modules, 18 MB, MSVC. The rules were finished before it
was built, and it was measured once. `pip`, `setuptools` and the lexers of Pygments were left out to
shorten the build.

| | function | method | generator | module start | named | wrong | constants |
|---|---|---|---|---|---|---|---|
| 2.8.10 | 582/587 | 1,224/1,239 | 145/145 | 235/235 | 99.0 % of 1,971 functions | 0 | 26,791/26,791 |
| 4.4.4 | 582/587 | 1,225/1,240 | 145/145 | 235/235 | 99.0 % of 1,972 functions | 0 | 24,321/24,321 |

Not named, in each version: 18 functions at 3 merged addresses, and 2 inner functions with the same
name, for which the compiler joined the two creating calls into one. All names are `CONFIRMED`. 61 names
belong to functions without code of their own. HTTPie has no coroutine.

Ghidra's analysis took about 4.5 minutes and the script 20 to 36 seconds, with two programs being
measured at the same time.

HTTPie is in the list of known libraries, so only `__main__` is a `USER_CANDIDATE` there. No rate was
measured for the module classes.

### Linux and macOS

The same 8 samples with Python 3.12, built for both systems and both processors: GCC 16.2.1 for Linux x86-64, GCC 14.4 for
Linux ARM64, and clang 23.1.7 with LLVM's linker for macOS. All were built on one Linux computer and none was run.
Apple's own tools were not used.

| | function | method | generator | coroutine | async generator | module start | wrong |
|---|---|---|---|---|---|---|---|
| Linux x86-64, 2.8.10 | 113/113 | 21/21 | 12/12 | 8/8 | 2/2 | 15/15 | 0 |
| Linux x86-64, 4.4.4 | 115/115 | 21/21 | 7/12 | 8/8 | 2/2 | 16/16 | 0 |
| Linux ARM64, 2.8.10 | 113/113 | 21/21 | 11/12 | 8/8 | 2/2 | 15/15 | 0 |
| Linux ARM64, 4.4.4 | 115/115 | 21/21 | 11/12 | 8/8 | 2/2 | 16/16 | 0 |
| macOS x86-64 and ARM64, 2.8.10, each | 113/113 | 21/21 | 12/12 | 8/8 | 2/2 | 15/15 | 0 |
| macOS x86-64 and ARM64, 4.4.4, each | 115/115 | 21/21 | 12/12 | 8/8 | 2/2 | 16/16 | 0 |

All names are `CONFIRMED`, except five in Linux ARM64 programs of 4.4.4. Four more Linux programs of 2.8.10 were built
with link time optimization: 79 of 82 functions got a name, none was wrong. Missing are two module starts and a method.

**These numbers are no independent test.** The rules were written with `s01`, `s03` and `s06`. The other five samples
were kept back, but the rules were corrected twice after looking at them. The first results were:

- `s02`, `s04` and `s07`: a wrong name in each of the two `s07` programs for macOS ARM64, where the function starts with a
  real `nop`. In `s02` for Linux with 4.4.4, two functions and three generators had no name.
- `s05` and `s08`, with the corrected rules: no wrong name, but in `s08` for Linux with 4.4.4 only 26 of 73 functions
  (ARM64: 25), none of the 7 methods and not all generators had one. GCC had put the creating function into its
  callers, so there was no call to read.
- All constants of all five samples were right from the start.

**A larger program.** HTTPie 3.2.4 with its libraries for Linux x86-64, Nuitka 4.4.4, 493 compiled modules, 41 MB. Nobody
looked at it until the rules were finished. The script was too slow for it: the first try was stopped after 10 minutes
without a result. The script was then made faster, and the results of the 68 small programs stayed the same. The
first complete result is below. Unlike the Windows build, this one has the lexers of Pygments, about 260 of its modules:

| function | method | generator | module start | named | wrong | constants |
|---|---|---|---|---|---|---|
| 604/604 | 1,742/1,742 | 321/321 | 493/493 | 100 % of 3,160 functions | 0 | 62,331/62,331 |

All names are `CONFIRMED`. Ghidra's analysis took about 17 minutes and the script 80 seconds, with other programs being
measured at the same time. There is no such test for ARM64 or macOS.

| Constants | Slots | Labeled correctly | Wrong labels |
|---|---|---|---|
| Each of the 4 targets, 8 samples, Nuitka 2.8.10 | 4,506 | 4,506 | 0 |
| Each of the 4 targets, 8 samples, Nuitka 4.4.4 | 4,546 | 4,546 | 0 |
| 4 Linux programs with link time optimization, 2.8.10 | 2,216 | 2,216 | 0 |

### Constants of Windows programs

Ghidra 12.2 with default analysis, Python 3.12. The script got the program without symbols; its
labels were then compared with the table addresses in the PDB (MSVC) or DWARF data (MinGW64) of the
same build, and the values with Nuitka's own `.const` files.

| Builds | Slots | Labeled correctly | Wrong labels |
|---|---|---|---|
| MSVC, 8 samples, Nuitka 2.8.10 | 4,538 | 4,538 | 0 |
| MSVC, 8 samples, Nuitka 4.4.4 | 4,566 | 4,566 | 0 |
| MinGW64, 3 samples, Nuitka 2.8.10 | 1,552 | 1,552 | 0 |
| MinGW64, 3 samples, Nuitka 4.4.4 | 1,593 | 1,593 | 0 |

`s08_thirdparty` (MSVC) and `s06_nested` (MinGW64) were held out while the rules were written.
Two normal MSVC builds without any symbols were labeled completely, too. They have no symbols of
their own, so they were compared with the build that has them.

Seven ordinary programs (five from Wine, two launchers from pip) stayed exactly as they were.

The largest of these samples (6.4 MB) takes one to two seconds for the script. Ghidra's own analysis of
the same file took 31 seconds.

## Tests

The tests need a Python with PyGhidra and pytest, and are skipped otherwise:

```bash
GHIDRA_INSTALL_DIR=/opt/ghidra python -m pytest tests
```

`tests/tools/measure_functions.py` and `tests/tools/measure_ghidra.py` make the tables above,
`tests/tools/unchanged.py` compares a program before and after.
