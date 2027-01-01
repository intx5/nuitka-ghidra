# nuitka_constants

Reads the constants of a Nuitka program for Windows, Linux or macOS and writes them as JSON. Standard library only.
The program is only read, never run. The tests pass with Python 3.9 to 3.14.

```
cd core
python -m nuitka_constants program.exe -o constants.json
```

Exit code: 0 everything was read, 2 read with problems, 1 nothing was read.

## Status

| `status` | Meaning |
|---|---|
| `OK` | every constant of every block was read |
| `PARTIAL` | something was damaged or unknown; `issues` says what and where |
| `AMBIGUOUS` | the format version is not clear; only values that both layouts agree on are given |
| `ONEFILE` | extract the program first, see [Onefile programs](#onefile-programs) |
| `NUITKA_NO_CONSTANTS` | Nuitka, but no readable constants |
| `NOT_NUITKA`, `UNKNOWN_FORMAT`, `UNSUPPORTED`, `TOO_LARGE` | nothing was read |

`file.format` is `PE`, `ELF` or `Mach-O`, and `file.machine` is `x86-64` or `ARM64`. Windows programs for ARM64 and all
32 bit programs are `UNSUPPORTED`. A universal macOS program holds one program per processor. Take one out first, for
example with `lipo -thin arm64`.

`version` keeps two questions apart:

- `structure`: is the blob read in the right way? `CONFIRMED` if the checksum is right and there
  are no issues, else `LIKELY`. Without a checksum, the Ghidra script can confirm it by the calls
  that load the blob.
- `integrity`: are the bytes what Nuitka wrote? `CHECKED` if the checksum is right, else
  `UNCHECKED`. Since Nuitka 4.1 there is no checksum, so it is always `UNCHECKED`: **a letter that
  was changed inside such a blob cannot be noticed**, and the values are what the file holds.

## Constants

`blocks` has one entry per module, in file order. `""` is the block of constants that all modules
share. Each constant has:

- `index`: its place in the module's table, which gives the address later,
- `tag`: the type byte,
- `offset` and `size`: in bytes, from the start of the blob (`blob.file_offset`),
- `value`: an object with a `type`.

Values never lose information:

| Python value | JSON |
|---|---|
| integer | decimal text, or hexadecimal text with `0x` above 1024 bits |
| float, NaN, infinity | `value` as text and `bits`, the 64 bits in hexadecimal |
| bytes, bytearray | `hex` |
| text that is not valid Unicode | `value` for reading, `utf8_hex` with the exact bytes, `lossy: true` |
| embedded file or bytecode | `size`, `data_offset` and `sha256`; the data stays in the file |

## Onefile programs

```
python -m nuitka_constants.onefile program.exe -o NEW_FOLDER
```

This writes the files inside a onefile program to a new folder. Nothing is run. Most of these programs need
Python 3.14 or the package `zstandard`; it is the only optional package here. Names that are not safe are
not written, and there are limits for the number and size of files and for memory.
[docs/ONEFILE.md](../docs/ONEFILE.md) has the details.

10,000 damaged versions of the two real onefile programs, some packed again from their files, gave no
crash, no slow case and nothing outside the folder. Without checksums, which is the default, about 38 %
of the changes inside the compressed data gave a wrong file with the status `OK`. In the 4,000 cases
with checksums, which we added ourselves, this never happened. A changed letter in a file name is never
noticed.

## Measured

Each decoded value was compared with the value that Nuitka wrote to its own `.const` files,
which are read without unpickling. Python 3.12 where nothing else is said, Nuitka 2.8.10 and 4.4.4.

| Builds | Constants | Right |
|---|---|---|
| 18 Windows programs used during development (16 with symbols or MinGW64, 2 normal) | 8,579 | all |
| 4 held-out Windows programs, measured once: `s08_thirdparty`, MinGW64 `s06_nested` | 3,252 | all |
| `s11_versions` (`s01` to `s09` in one program), Windows, Python 3.11.9 and 3.13.17 | 6,923 | all |
| 68 small programs for Linux and macOS, x86-64 and ARM64 | 38,424 | all |
| HTTPie 3.2.4 for Linux x86-64, Nuitka 4.4.4 | 62,331 | all |
| `s01_class` and `s09_tags` with Nuitka 4.0.8 and 4.1.3, local Linux builds in a test PE | 1,718 | all |
| `s09_tags` and about 490 standard library modules, local Linux builds in a test PE | 181,301 | all |

`s06_nested` was also a development sample with MSVC, and its blob is the same with MinGW64. So
the MinGW64 half of the held-out set only tests finding the blob; `s08_thirdparty` tests values.

Damaged files, 124,200 cases with fresh seeds after the last fix: no crash, no lost constants
without a report. For 4.4, about 9 % of the cases in small programs and 18 % in real ones changed
a value unnoticed, because that blob has no checksum. For 2.8 this never happened.
