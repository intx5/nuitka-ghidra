# Onefile programs

A onefile program is a small loader with the real program packed inside. nuitka-ghidra recognizes it but
does not unpack it. These tools by other authors do, without running it. We read the code that is used here
and tried it on one onefile program per version.

**Extract malware only in a virtual machine without network.** Install the tools before you cut the network.

| Made with | Tool | Our result |
|---|---|---|
| Nuitka 2.8.10 | [tocorator](https://github.com/DimaReverse/tocorator/tree/3852d830854e9b014de3a3df7582f2528e0ecbb4), commit `3852d83`, MIT | all 6 files |
| Nuitka 4.4.4 | [nuitka-decompiler](https://github.com/Gisnsl/nuitka-decompiler/tree/141a029d0aa1f98d96d511563953eb0248480377), commit `141a029`, MIT, its onefile part only | all 6 files |

Each tool opens only the version in its row. The constants of both extracted programs were the same as
in a normal build of the same source. If you do not know the version, try both.

The commands below install exactly these commits. We did not read or try newer ones.

## Nuitka 2.8.10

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

## Nuitka 4.4.4

```bash
pip install "nuitka-decompiler[onefile] @ git+https://github.com/Gisnsl/nuitka-decompiler@141a029d0aa1f98d96d511563953eb0248480377"
```

```bash
python -c "import sys, pathlib; from nuitka_decompiler.onefile import unpack_onefile as u; r = u(pathlib.Path(sys.argv[1]).read_bytes(), sys.argv[2]); print(*r['written'], *r['errors'], sep='\n')" program.exe extracted
```

Do not use the command `nuitka-decompiler` on malware for this. It also decodes embedded bytecode with
Python's `marshal`, which is not safe with hostile data.

## After that

Import the extracted `.dll` or `.exe` that has the name of the program. In our samples it is a DLL.

[nuitka-extractor](https://github.com/extremecoders-re/nuitka-extractor) (commit `a0a50f9`) did not work
on our samples: it wrote damaged files for 2.8.10 and found nothing in 4.4.4.
