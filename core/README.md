# nuitka_constants

Reads the constants of a Nuitka program and writes them as JSON. Standard library only.
The program is only read, never run. Tested with Python 3.12.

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
| `ONEFILE` | extract the program first |
| `NUITKA_NO_CONSTANTS` | Nuitka, but no readable constants |
| `NOT_NUITKA`, `NOT_PE`, `UNSUPPORTED`, `TOO_LARGE` | nothing was read |

`version.confidence` is `CONFIRMED` only if the checksum of the blob is right, so only up to
Nuitka 4.0. Newer blobs have no checksum and stay `LIKELY`. **A letter that was changed inside
such a blob cannot be noticed**: the values are what the file holds.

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

## Measured

Each decoded value was compared with the value that Nuitka wrote to its own `.const` files,
which are read without unpickling. Python 3.12, Nuitka 2.8.10 and 4.4.4.

| Builds | Constants | Right |
|---|---|---|
| 18 Windows programs used during development (16 with symbols or MinGW64, 2 normal) | 8,579 | all |
| 4 held-out Windows programs, measured once: `s08_thirdparty`, MinGW64 `s06_nested` | 3,252 | all |
| `s09_tags` and about 490 standard library modules, local Linux builds in a test PE | 181,301 | all |

`s06_nested` was also a development sample with MSVC, and its blob is the same with MinGW64. So
the MinGW64 half of the held-out set only tests finding the blob; `s08_thirdparty` tests values.

Damaged files, 124,200 cases with fresh seeds after the last fix: no crash, no lost constants
without a report. For 4.4, about 9 % of the cases in small programs and 18 % in real ones changed
a value unnoticed, because that blob has no checksum. For 2.8 this never happened.
