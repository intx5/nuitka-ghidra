# Onefile programs

A onefile program is a small loader with the real program packed inside. nuitka-ghidra can unpack it
without running it. This was tried on one real onefile program for each of Nuitka 2.8.10 and 4.4.4.

**Extract malware only in a virtual machine without network.** The extracted files are the malware itself.
Nothing here runs them, and you should not either.

## Extract

```bash
cd core
```

```bash
python -m nuitka_constants.onefile program.exe -o NEW_FOLDER
```

Most onefile programs are compressed with zstd. Python 3.14 or newer can read that. For Python 3.9 to 3.13,
install one package first, before you cut the network:

```bash
python -m pip install zstandard
```

The folder must be new or empty. Exit code: 0 everything was extracted, 2 extracted with problems, 1 nothing
was extracted.

| Message | Meaning |
|---|---|
| `OK` | all files were extracted and the sizes fit |
| `PARTIAL` | something is damaged, missing or not safe to write; the lines before it say what and where |
| `FAILED` | nothing was extracted; the lines before it say why |
| `NOT_ONEFILE`, `NOT_PE`, `TOO_LARGE` | there was nothing to extract, or the file was not read |

- A file that is not complete or has a wrong checksum gets the ending `.damaged`.
- A file is not written if its name could lead out of the folder or is special on Windows. The names are
  shown as escaped text.
- **By default, Nuitka stores no checksums.** A byte that was changed inside such a program may not be
  noticed, even if the message is `OK`.
- With `PARTIAL` and no checksums, a file without the ending `.damaged` can be wrong too.

## After that

Import the extracted `.dll` or `.exe` that has the name of the program. It is the first one in the list. In our
samples it is a DLL.

## Not supported

Onefile programs for Linux and macOS, programs made with `--onefile-as-archive` or in Nuitka's debug mode, and
versions of Nuitka with another format. The command then stops and says so.

## If it does not work

These tools by other authors also unpack without running the program. We read the code that is used here and
tried exactly these commits, on the same two programs. Each opens only the version in its row.

| Made with | Tool | Our result |
|---|---|---|
| Nuitka 2.8.10 | [tocorator](https://github.com/DimaReverse/tocorator/tree/3852d830854e9b014de3a3df7582f2528e0ecbb4), commit `3852d83`, MIT | all 6 files |
| Nuitka 4.4.4 | [nuitka-decompiler](https://github.com/Gisnsl/nuitka-decompiler/tree/141a029d0aa1f98d96d511563953eb0248480377), commit `141a029`, MIT, its onefile part only | all 6 files |

For 2.8.10. It also writes `RUN_APP.pyw`. **Do not open that file: it starts the extracted program.**

```bash
git clone https://github.com/DimaReverse/tocorator
git -C tocorator checkout --detach 3852d830854e9b014de3a3df7582f2528e0ecbb4
pip install zstandard==0.26.0 pefile==2024.8.26
python tocorator/nuitka_onefile_extractor.py program.exe -o extracted
```

For 4.4.4. **Do not use the command `nuitka-decompiler` on malware for this.** It also decodes embedded
bytecode with Python's `marshal`, which is not safe with hostile data.

```bash
pip install "nuitka-decompiler[onefile] @ git+https://github.com/Gisnsl/nuitka-decompiler@141a029d0aa1f98d96d511563953eb0248480377"
python -c "import sys, pathlib; from nuitka_decompiler.onefile import unpack_onefile as u; r = u(pathlib.Path(sys.argv[1]).read_bytes(), sys.argv[2]); print(*r['written'], *r['errors'], sep='\n')" program.exe extracted
```

[nuitka-extractor](https://github.com/extremecoders-re/nuitka-extractor) (commit `a0a50f9`) did not work
on our samples: it wrote damaged files for 2.8.10 and found nothing in 4.4.4.
