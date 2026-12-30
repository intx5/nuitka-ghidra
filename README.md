# nuitka-ghidra

Makes Windows programs that were compiled with Nuitka readable in Ghidra: it decodes their constants
and gives constants, functions and modules their Python names back.

It is meant for malware analysis and other defensive work. The program is only read, never run. The
aim is a readable decompiler view, not the Python source.

## Before and after

`render(rows)` from one of our test programs, Nuitka 4.4.4, MSVC, no symbols. Shortened.

```python
def render(rows):
    table = tabulate(rows, headers=("item", "price"), tablefmt="github")
    return APP_NAME + "\n" + table
```

Ghidra alone:

```c
longlong FUN_14000db80(longlong param_1,undefined8 param_2,undefined8 *param_3)

  uVar14 = FUN_140081a80(param_1,DAT_1405466c0,DAT_1405466b0);
  plVar7 = (longlong *)FUN_140009160(DAT_140548e10,DAT_140546708);
  FUN_140095960(param_1,lVar12,&local_res20,DAT_1405466c8 + 0x18,DAT_1405466d0);
  plVar8 = (longlong *)FUN_140009160(DAT_140548e10,DAT_140546728);
```

With this script:

```c
/* render(rows)
   [Nuitka shopapp.report, function, line 8, name CONFIRMED] */
longlong nuitka::shopapp.report::render(longlong param_1,undefined8 param_2,undefined8 *param_3)

  uVar14 = FUN_140081a80(param_1,code_render,DAT_1405466b0);
  plVar7 = (longlong *)FUN_140009160(DAT_140548e10,str_tabulate);
  FUN_140095960(param_1,lVar12,&local_res20,tuple_item_price_github + 0x18,tuple_headers_tablefmt);
  plVar8 = (longlong *)FUN_140009160(DAT_140548e10,str_APP_NAME);
```

The full value of a constant is in its comment. The functions of Nuitka and Python themselves, such as
`FUN_140009160`, get no names.

The script also lists all modules by their likely origin and sets bookmarks at URLs, IP addresses, file
paths and registry keys. [ghidra/README.md](ghidra/README.md) describes everything it adds.

## Install

You need:

- **Ghidra 12.2.** PyGhidra is part of it. Other versions were not tested.
- **A 64-bit JDK, version 25 or newer**, as [Ghidra 12.2 requires](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/GhidraDocs/GettingStarted.md#minimum-requirements).
  We tested with JDK 27.
- **Python 3.9 to 3.15**, the versions that PyGhidra supports. We tested the script in Ghidra with 3.12.

Then:

1. Unpack `nuitka-ghidra-0.1.0.zip` anywhere. Keep its folders `core` and `ghidra` next to each other.
2. Start Ghidra with `support/pyghidraRun` (Windows: `support\pyghidraRun.bat`), from another folder than
   the one you unpacked.
3. Open the Script Manager, click **Manage Script Directories** and add the unpacked folder `ghidra`.

This tool needs no other packages.

## Use

1. If the program is a onefile program, [extract it first](#onefile-programs).
2. Import the program into Ghidra and let the auto analysis finish.
3. Run `NuitkaGhidra.java` in the Script Manager, category Nuitka.
4. Read what it found. It asks before it changes anything, and one Undo takes everything back.

Names and comments that are already there always stay.

Without the GUI, with `dry-run` instead of `apply` to change nothing:

```bash
support/pyghidraRun --headless PROJECT_FOLDER PROJECT_NAME -import program.exe -scriptPath /path/to/nuitka-ghidra-0.1.0/ghidra -postScript NuitkaGhidra.java apply
```

The constants alone, as JSON and without Ghidra:

```bash
cd core && python -m nuitka_constants program.exe -o constants.json
```

## Onefile programs

A onefile program is a small loader with the real program packed inside. This tool recognizes it but
does not unpack it. These tools by other authors do, without running it. We read the code that is used
here and tried it on one onefile program per version.

| Made with | Tool | Our result |
|---|---|---|
| Nuitka 2.8.10 | [tocorator](https://github.com/DimaReverse/tocorator/tree/3852d830854e9b014de3a3df7582f2528e0ecbb4), commit `3852d83`, MIT | all 6 files |
| Nuitka 4.4.4 | [nuitka-decompiler](https://github.com/Gisnsl/nuitka-decompiler/tree/141a029d0aa1f98d96d511563953eb0248480377), commit `141a029`, MIT, its onefile part only | all 6 files |

Each tool opens only the version in its row. The constants of both extracted programs were the same as
in a normal build of the same source. If you do not know the version, try both.

The commands below install exactly these commits. We did not read or try newer ones.

Nuitka 2.8.10:

```bash
git clone https://github.com/DimaReverse/tocorator
```

```bash
git -C tocorator checkout --detach 3852d830854e9b014de3a3df7582f2528e0ecbb4
```

```bash
pip install zstandard==0.26.0 pefile==2024.8.26
```

```bash
python tocorator/nuitka_onefile_extractor.py program.exe -o extracted
```

It also writes `RUN_APP.pyw`. **Do not open that file: it starts the extracted program.**

Nuitka 4.4.4:

```bash
pip install "nuitka-decompiler[onefile] @ git+https://github.com/Gisnsl/nuitka-decompiler@141a029d0aa1f98d96d511563953eb0248480377"
```

```bash
python -c "import sys, pathlib; from nuitka_decompiler.onefile import unpack_onefile as u; r = u(pathlib.Path(sys.argv[1]).read_bytes(), sys.argv[2]); print(*r['written'], *r['errors'], sep='\n')" program.exe extracted
```

Do not use the command `nuitka-decompiler` on malware for this. It also decodes embedded bytecode with
Python's `marshal`, which is not safe with hostile data.

Then import the extracted `.dll` or `.exe` that has the name of the program. In our samples it is a DLL.

[nuitka-extractor](https://github.com/extremecoders-re/nuitka-extractor) (commit `a0a50f9`) did not work
on our samples: it wrote damaged files for 2.8.10 and found nothing in 4.4.4.

Extract malware only in a virtual machine without network.

## Measured

The script got programs without symbols. Its names were then compared with the symbols of the same
build, and the constants with the files that Nuitka itself wrote.

| Programs | Functions named | Constants labeled | Wrong names |
|---|---|---|---|
| 8 small samples, MSVC, Nuitka 2.8.10 | 167 of 171 | 4,538 of 4,538 | 0 |
| 8 small samples, MSVC, Nuitka 4.4.4 | 169 of 173 | 4,566 of 4,566 | 0 |
| 2 small samples, MinGW64, Nuitka 2.8.10 | 20 of 20 | 895 of 895 | 0 |
| 2 small samples, MinGW64, Nuitka 4.4.4 | 20 of 20 | 940 of 940 | 0 |
| 9 small samples in one program, Python 3.11 and 3.13, MSVC, Nuitka 2.8.10 | 326 of 336 | 3,612 of 3,612 | 0 |
| The same, Nuitka 4.4.4 | 330 of 340 | 3,311 of 3,311 | 0 |
| HTTPie 3.2.4, MSVC, Nuitka 2.8.10 | 1,951 of 1,971 | 26,791 of 26,791 | 0 |
| HTTPie 3.2.4, MSVC, Nuitka 4.4.4 | 1,952 of 1,972 | 24,321 of 24,321 | 0 |

"Functions" are functions, methods, generators, coroutines and module starts that have code of their
own. Almost all missing ones share their code or the call that creates them with another function, so no
single name would be right. In each of the four programs with Python 3.11 or 3.13, one more has no name
because Ghidra did not recognize that very small function. Its sample was not built for Windows with
Python 3.12, so this says nothing about the Python version.

- 184 damaged programs caused no crash, no wrong address and no wrong name marked `CONFIRMED`.
- 7 ordinary programs that were not made with Nuitka stayed exactly as they were.
- HTTPie (18 MB) took Ghidra 4.5 minutes to analyze, and the script 20 to 36 seconds.

[ghidra/README.md](ghidra/README.md#measured) has the numbers by kind and how they were made.

### What these numbers do not show

- **HTTPie was built incomplete.** pip, setuptools and the lexers of Pygments were left out to shorten
  the build.
- **Coroutines were not measured with MinGW64.** No sample has them. With MSVC there is one
  sample with 4 coroutines and an async generator. Nuitka compiled it into the program twice, because it
  uses multiprocessing, so the table counts them twice.
- **Python 3.11 and 3.13 were measured with small samples and MSVC only.** Everything else contains
  Python 3.12. Other versions were not tried.
- All samples are harmless programs that we compiled. No real malware was analyzed.
- Some rules were corrected after a first look at the two samples that were kept back for a final test,
  so those two are no independent test any more. HTTPie was built after that and measured once.
- How often the likely origin of a module is right was not measured.
- **Ghidra's GUI was not tested.** All runs were headless. The menu entry, the question before changes and
  the message for a Ghidra without PyGhidra were not tried in a window.

## Made with AI, checked against the compiler

An AI model, Claude by Anthropic, wrote most of the code, the tests and these documents. A person set the
goals and the safety rules and approved each stage. There was no independent review of the code.

So the results do not rest on what the AI says about its own work:

- The right answers come from the compiler and from Nuitka: the symbols (PDB or DWARF) of the same build,
  and the constant files that Nuitka wrote. The script never sees them.
- Every name, address and value is compared one by one. Misses are counted and listed above.
- Damaged programs and programs made without Nuitka are part of the tests.
- You can repeat it. The samples, the build workflow and the measuring scripts are in this repository.

This shows how well it works on our samples. It does not prove that it is right on yours, so check names
that matter.

## Supported

| | Supported | Not supported |
|---|---|---|
| Nuitka | 2.8.10 and 4.4.4 | Commercial. Other versions may work but were not measured in Ghidra |
| Python in the program | 3.11, 3.12 and 3.13 | Other versions were not tried |
| Program | Windows PE, x86-64, standalone | Linux, macOS, ARM, 32 bit, compiled modules (`.pyd`) |
| Compiler | MSVC, MinGW64 | ClangCL was not tested |
| Ghidra | 12.2 with PyGhidra | Ghidra without PyGhidra |

The tests without Ghidra pass with Python 3.9 to 3.14. The Python that runs this tool does not have to
be the version inside the program.

## Limits

- It names what is stored in the program. Text that is built or decrypted at run time is not found.
- `CONFIRMED` means that two independent places in the program agree on the name. It does not mean that
  the name is honest. A hostile program can call its functions and modules anything it likes.
- Modules are sorted into user, library and standard library by name only. Use this to decide where to
  look first, never to decide that something is harmless.
- Since Nuitka 4.1 the constants have no checksum. A value that was changed in the file cannot be noticed.
- Protected or packed programs must be unpacked first.

## Safety

The tool never runs the program, uses no debugger, makes no network connections and does not use
`pickle`, `marshal`, `eval` or `exec`. Every read is checked. Addresses in the summary and in bookmarks
are defanged; comments show the real value as plain text.

Treat the analyzed file as malware anyway. [SECURITY.md](SECURITY.md) says how to report a problem.

## Development

[FORMAT.md](FORMAT.md) describes the format and how sure each statement is.
[NOTICE-RESEARCH.md](NOTICE-RESEARCH.md) lists what was read to learn it. The tests without Ghidra:

```bash
python -m pip install --require-hashes -r tests/requirements/test.txt
```

```bash
python -m pytest tests
```

## License

[Apache-2.0](LICENSE). Copyright 2026 the nuitka-ghidra authors.

This is an independent project. It is not affiliated with, endorsed by or supported by the National
Security Agency, the Ghidra project or Nuitka. Their names are used only to say what the tool works with.
