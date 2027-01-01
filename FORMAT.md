# Nuitka constants format, as observed

This file describes how Nuitka stores constants and function names in compiled
programs, for the two versions this project supports:

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Commit | `1c471f6faa9038d08dafda9e6ce13c71eb0c90ea` | `9079954ec29f7ee1b6dc2a47f3f75413cb9e8fb4` |
| License | Apache-2.0 | AGPL-3.0 with a runtime exception |

All builds use Python 3.12, except four Windows builds with 3.11.9 and 3.13.17. No Nuitka
code is copied into this repository. For 4.x, the source was read only to learn the format.

## How sure each statement is

- **[S]** read in the Nuitka source of that version.
- **[L]** also seen in real bytes or generated C code from local builds: 8 samples x
  2 versions, on Linux, Python 3.12.16, GCC.
- **[V]** decoded values compared with the values that Nuitka itself wrote to its
  `.const` files, for `s09_tags.py` and for about 490 standard library modules
  compiled as a normal package, both versions, on Linux: 181,301 constants, no
  difference.
- **UNVERIFIED** read in the source only and never met in a build.
- **[W]** seen in our first 20 Windows x86-64 builds, Python 3.12.10: all 8 samples with
  MSVC and 2 samples with MinGW64, each with both versions. Section 7 lists the
  compilers.
- **[O]** seen in our builds for Linux and macOS, on x86-64 and ARM64, Python 3.12.10, with both
  versions. All were made on one Linux computer. Section 7 says how.

The programs were compiled and read, never executed.

## 1. Where the blob is

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Header | `u32 crc32`, `u32 size`, then blocks [W] | none, starts with the first block [W] |
| CRC-32 covers | everything after the 8-byte header [W] | not applicable |
| Place, MSVC and MinGW64 | resource type `RT_RCDATA` (10), id 3, in `.rsrc` [W] | COFF object linked into `.rdata`, 16-byte aligned [W] |
| Blob file in the build folder | `__constants.bin` [L] | `blobs/__constant.bin` [L] |

For one sample and version, MSVC and MinGW64 programs hold the same blob, byte for
byte [W].

Programs for Linux and macOS have no resources. The blocks are the same, and the header of 2.8.10 stands directly
before them, too [O]:

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Linux | header and blocks in `.rodata`, or in `.data` [O] | blocks in `.rodata`, or in `.data` [O] |
| macOS | header and blocks in a section and segment of their own, `constants,constants` [O] | blocks in `constant_bin,constant_bin` [O] |

On Linux, the way in which the C compiler includes the file decides the section. It was `.data` in the ARM64 builds
with link time optimization, and `.rodata` in all others [O]. The section does not show the version: only the header does.

The change happened inside the 4.x series. Of the tags that were checked (2.0,
2.4.8, 2.8.10, 4.0, 4.0.8, 4.1.3, 4.2.2, 4.3.5, 4.4.4), the header and the
resource exist up to 4.0.8 and are gone from 4.1.3 on [S].

Local Linux builds of `s01_class` and `s09_tags` with 4.0.8 and 4.1.3 were read
correctly, all 1,718 constants [L]. Both use the 2.8 layout; 4.0.8 has a right checksum,
4.1.3 has no header. No 4.2 or 4.3 build was tested.

`NUITKA_RESOURCE_MODE` and ClangCL can select other placements [S], so a missing
resource does not prove that a 2.x file is not Nuitka. 4.4.4 also has an optional
mode with one separate blob per module and no name table
(`NUITKA_USE_DIRECT_CONSTANT_BLOBS`) [S]. It is off by default and unsupported.

## 2. Blocks

Both versions use the same block layout [W]:

```
name        zero-terminated UTF-8
u32 size    number of bytes that follow (count + constants + end mark)
u16 count   number of constants
...         constants
'.'         end mark, 0x2E
```

| Block name | Content |
|---|---|
| `""` (empty) | constants shared by the runtime |
| `.bytecode` | bytecode of modules that were not compiled to C |
| `.files` | data files, only when present [S] |
| anything else | one compiled module, by its full name |

There is no mark after the last block. The Nuitka loader compares names and jumps
by `size`; it never checks the end [S]. In all 20 Windows builds, following the
sizes ended exactly at the last byte of the blob [W].

Module names are not always real modules. With `multiprocessing`, both versions
add names such as `__parents_main__` and `multiprocessing-postLoad` [W].

## 3. Constant tags

Every constant starts with one tag byte. `varint` is little-endian base 128: seven
bits per byte, high bit set means more bytes follow.

The "Seen" column says whether the encoding of a known constant was found byte for
byte in the blobs of both versions, in the local and the Windows builds. "[V]" means
that it was seen in the local builds only.

| Tag | Meaning | Data | Seen |
|---|---|---|---|
| `p` | the same object as the previous output slot | | yes |
| `n` `t` `F` | None, True, False | | yes |
| `T` `L` | tuple, list | varint length, items | yes |
| `P` | frozenset | varint length, items | yes |
| `S` | set | varint length, items | [V] |
| `D` | dict | length, all keys, all values | yes |
| `l` `q` | int >= 0, int < 0 | varint of the absolute value | yes |
| `g` `G` | large int >= 0, < 0 | varint part count, then 31-bit parts, most significant first, each a varint | yes |
| `f` | float | 8-byte little-endian double | yes |
| `Z` | special float | byte: 0 `0.0`, 1 `-0.0`, 2 nan, 3 -nan, 4 inf, 5 -inf | yes, 2 only [V] |
| `j` | complex | two doubles | yes |
| `J` | complex with a special part | two float constants | yes |
| `s` | empty str | | yes |
| `w` | str of one UTF-8 byte | 1 byte | yes |
| `a` | str that looks like an attribute name | zero-terminated | yes |
| `u` | other str | zero-terminated UTF-8, surrogates allowed | yes |
| `v` | str that contains NUL | varint byte length, UTF-8 | yes |
| `c` | bytes without NUL, also empty bytes | zero-terminated | yes |
| `b` | other bytes | varint length, data | yes |
| `d` | one byte | 1 byte | yes |
| `B` | bytearray | varint length, data | yes |
| `:` | slice | 3 constants | yes |
| `;` | range | 3 constants | yes |
| `O` `E` | builtin, exception type | zero-terminated name | yes |
| `M` | unnamed builtin type | 1 byte, see below | 0 and 6 [V], others UNVERIFIED |
| `Q` | Ellipsis, NotImplemented, version info | 1 byte: 0, 1, 2 | [V] |
| `A` | generic alias | 2 constants: origin, arguments | [V] |
| `H` | union type | 1 constant: tuple of the types | [V] |
| `X` | raw data, the slot points to it | varint size, data | [V], by SHA-256 of the data |
| `C` | code object | section 4 | 4.4.4 only |
| `.` | end of block; anywhere else it is an error | | yes |

Details that are easy to get wrong:

- `l` and `q` stop at an absolute value of 2147483646. 2147483647 is already `g`
  with one part: `67 01 ff ff ff ff 07` [L].
- `p` is about object identity, not equality. In the list
  `[None, None, True, True, False, "same", "same", 7, 7]` the bytes are
  `n n t p F asame asame l7 p` [L]. Repeated `None` and that repeated string are
  written out in full.
- `x in {"r", "w"}` stores a frozenset, not a set [L].

- `M` counts in this order [S]: 0 NoneType, 1 ellipsis, 2 NotImplementedType,
  3 function, 4 generator, 5 builtin function, 6 code, 7 module, 8 version info,
  9 GenericAlias, 10 UnionType. Only 0 and 6 were met.
- A `set` display that is not changed can be stored in another order than in the
  source, because sets have no order [V].

### Differences in 4.4.4

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Empty dict | `D 00` [L] | `U` [L] |
| Dict with n entries | `D n` [L] | `D n-1` [L] |
| Dict with only str keys | `D n` [L] | `N n-1` [L] |
| frozendict, with str keys | not present | `e n`, `R n` (n is not reduced), UNVERIFIED |
| Module, class, genexpr code object | not present | `K`, `W`, `Y` [L] |

A 2.8.10 dict read with 4.4.4 rules, or the reverse, goes out of step without an
immediate error. The version must be decided before decoding, not guessed per tag.

## 4. Code objects

**2.8.10 does not store code objects in the blob** [L]. An encoder for tag `C`
exists but is behind an experimental option. Each module instead creates them in C,
with the line number, flags and argument counts as plain numbers in the code:

```
MAKE_CODE_OBJECT(filename, line, flags, name, qualname, varnames, freevars,
                 argcount, kwonly_count, posonly_count)
```

**4.4.4 stores them in the blob** [L]. Tag `C`:

```
varint flags
constant name
varint line - 1
constant varnames
varint argcount
constant qualname prefix     only with flag 0x1
constant freevars            only with flag 0x2
varint kwonly - 1            only with flag 0x4
varint posonly - 1           only with flag 0x8
```

Other flags: `0x30` mask (0x10 generator, 0x20 coroutine, 0x30 async generator),
`0x40` optimized, `0x80` new locals, `0x100` `*args`, `0x200` `**kwargs`, `0x400`
to `0x10000` `__future__` flags, `0x20000` no free variables.

The blob holds only the prefix [L]. The full qualified name is
`prefix + "." + name`, joined at run time [S]. Example,
`Outer.Middle.Inner.deep_method` on line 52 of `s01_class.py`:

```
43            C
c1 01         flags 0xC1: qualname prefix, optimized, new locals
61 ... 00     "deep_method"
33            line 51 + 1 = 52
54 02 ...     ("self", "value")
02            2 arguments
75 ... 00     "Outer.Middle.Inner"
```

`K` has flags only. `W` has flags, name, line - 1, varnames, [prefix]. `Y` has
flags, line - 1, varnames, [prefix], [freevars].

## 5. From constants to addresses

Each module owns a static table with one pointer per constant, in block order:

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Declaration | `static PyObject *mod_consts[N]` [L] | `static struct ModuleConstants` with N pointer members [L] |
| Address of constant i | `table + 8 * i` | `table + 8 * i` |

In every module of all 20 Windows builds, N equals the `count` field of its block [W].

The table is filled once per module:

```
loadConstantsBlob(tstate, table, "module name")
```

What the stripped Windows programs show [W]:

- `loadConstantsBlob` is a separate function in 20 of 20 builds and is called
  directly. It was not inlined with either compiler.
- The name is a constant address in `r8` right before the call, in every call.
- The set of names in these calls equals the set of block names in 20 of 20 builds.
  This is check 3 of section 8, done on the program alone.
- With MSVC, `rdx` holds the address of the module's table for every compiled module.
  For the name `""` it is the shared table. For `".bytecode"` it is the static array
  `bytecode_data`, 22 of 22 builds [W]. Its address can be in a register that was set much
  earlier (MSVC), and GCC can read a table address from a constant pointer (`.refptr`) [W].
- The same name can be passed by more than one call. `__main__` and `.bytecode` have
  two each.

On Linux and macOS, the calls are the same, with the arguments in the registers of these systems [O]:

| | 1st to 8th argument | after that, at the call |
|---|---|---|
| x86-64, Linux and macOS | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` | `[rsp]`, `[rsp + 8]`, ..., often written with `push` |
| ARM64, Linux | `x0` to `x7` | `[sp]`, `[sp + 8]`, ... |
| ARM64, macOS | `x0` to `x7` | the same, but a 32 bit number takes only 4 bytes |

Linkers for Linux store a text that is the end of another one only once [O]. So a block name can be the end of a longer
text in the program, with no zero byte before it.

## 6. Function names

Functions are created in `MAKE_FUNCTION_...` helpers in the C code [L]. In the
MSVC programs, about half of these are inlined into the module body, so only the calls
to `Nuitka_Function_New` can be relied on [W]:

```
Nuitka_Function_New(body, name, qualname, code_object, defaults, kw_defaults,
                    annotations, module, doc, closure, closure_count)
```

4.4.4 adds a twelfth argument, `type_params`. `name` and `qualname` are loaded from
the module table, so they connect `body` to its Python name. In the programs these
are `rcx` = body, `rdx` = name, `r8` = qualname, `r9` = code object [W].

MSVC reads each slot by its own address: `mov rdx, [slot]`. GCC may keep the table
address in a register: `mov rdx, [rsi + 0xd8]` [W]. The second form needs data flow
analysis to find the slot.

- `qualname` is NULL when it equals `name` [W].
- `body` is NULL when the function only returns a constant [W]. Such a function has
  **no code of its own in the program**. The helper then calls
  `Nuitka_Function_EnableConstReturn...`, or nothing when the constant is None. The
  name can be listed, but there is no function to rename. `Rectangle.unit_name` in
  `s01_class.py` is an example. Reports show these functions as a separate number.
  The 80 % naming goal counts only functions that have code at an address. In the 8
  MSVC samples this is 5 of 139 functions with 2.8.10 and 4 of 139 with 4.4.4.
- Generators, coroutines and async generators have a second body that holds the
  real code. It is passed to `Nuitka_Generator_New`, `Nuitka_Coroutine_New` or
  `Nuitka_Asyncgen_New`, together with its names.

Arguments of the creating functions, as the programs pass them [W]:

| Function | Arguments |
|---|---|
| `Nuitka_Function_New` | code, name, qualname, code object, ... |
| `Nuitka_Generator_New`, `Nuitka_Asyncgen_New` | code, module, name, qualname, code object, closure, ... |
| `Nuitka_Coroutine_New` | tstate, code, module, name, qualname, code object, ... |

The code object is a second, separate source for the name:

- 4.4.4: a constant of type code (section 4). It is completed by `USE_CODE_OBJECT(tstate, constant, filename)`.
- 2.8.10: a variable that is written once, when the module starts, with the result of
  `makeCodeObject(filename, line, flags, name, qualname, varnames, freevars, argcount, kwonly, posonly)`.

GCC leaves out arguments that are the same in all calls, so the ones after them move to other places [W] [O]. It can
also make a second copy of a creating function for some of the calls [O].

With 4.4.4 on Linux, GCC puts `Nuitka_Function_New` and `Nuitka_Generator_New` into many of their callers, so there is
no call at all [O]. The caller then fills the new object itself. These offsets were seen with Python 3.12 on
x86-64 and ARM64:

| | code | name | qualname | code object | address of a helper |
|---|---|---|---|---|---|
| function | `0x78` | `0x18` | `0xb8` | `0x30` | `0x80` |
| generator | `0x48` | `0x18` | `0x28` | `0x58` | |

The qualname is often read on one of two ways, because the creating function takes the name if it is `NULL`. On x86-64,
GCC can write the name together with another value from a 16 byte register.

If a program creates only one generator, the body is not an argument [W]. MSVC makes a version of
`Nuitka_Generator_New` that contains its address. GCC puts the whole function into its only caller.

### Module table

The program has one table with all modules [W] [O]. The start function of a compiled module is
`modulecode_...` (2.8.10) or `module_code_...` (4.4.4). It loads the constants itself or, in larger
modules, calls a small function that does.

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Size of an entry | 32 bytes | 128 bytes |
| Name (pointer) | 0 | 0 |
| Start function, NULL for bytecode and extension modules | 8 | 56 |
| Index in `.bytecode`, size of the bytecode (two 32 bit numbers) | 16 | 104 |

The C name spells `$` as `$$36$` in 2.8.10 and as `$` in 4.4.4 [L]:

```
2.8.10  impl___main__$$36$$$36$$$36$function__10_deep_method
4.4.4   impl___main__$$$function__10_deep_method
```

## 7. Compiler differences

| | MSVC [W] | MinGW64 [W] |
|---|---|---|
| Compiler, 2.8.10 | cl 19.44.35230, linker 14.44 | GCC 14.2.0, binutils 2.43 |
| Compiler, 4.4.4 | the same | GCC 15.2.0, binutils 2.46 |
| Where the compiler comes from | build machine (Visual Studio 2022) | downloaded by Nuitka |
| Symbols with `--unstripped` | separate PDB file | inside the EXE |
| Link-time optimization | yes, both versions | yes in 4.4.4, no sign of it in 2.8.10 |
| Functions with identical code | one shared address | two addresses |

### Builds for Linux and macOS

All of them were made on one Linux computer with `tests/tools/build_other.py` [O]. None was run.

| Target | C compiler | Linker |
|---|---|---|
| Linux, x86-64 | GCC 16.2.1 of the system | GNU ld |
| Linux, ARM64 | GCC 14.4 from conda-forge, as a cross compiler | GNU ld |
| macOS, both | clang 23.1.7 | `ld64.lld` 23.1.7 of LLVM |

**The macOS programs were not made with Apple's tools**, and Nuitka ran on Linux. It wrote the same C code and called the
compiler as for the target, but its last steps after linking did not finish. With Apple's compiler and
linker, details can differ.

With the Python that we used, Nuitka 2.8.10 turns link time optimization off on Linux. The Pythons of several Linux
distributions turn it on, so some builds were repeated with `--lto=yes` (names with `-lto`).

### MSVC flags

The linker options, the same in all 16 MSVC builds, as stored in the PDB [W]:

```
2.8.10  /LTCG /DEBUG /INCREMENTAL:NO /OPT:REF /OPT:ICF
4.4.4   /LTCG /DEBUG /INCREMENTAL:NO /OPT:REF /OPT:ICF
```

`--unstripped` is meant to add only debug information. The table compares our build
with a normal one, by the Nuitka source and Microsoft's documentation.

| | Our build | Normal build |
|---|---|---|
| `/OPT:REF`, `/OPT:ICF` | on, we pass them [W] | on, linker default without `/DEBUG` |
| `/INCREMENTAL:NO` | passed by Nuitka [W] | passed by Nuitka [S] |
| `/GL` with `/LTCG` | on [W] | on [S] |
| `/Gy` | on, each function is its own COMDAT [W] | on [S] |
| `/Z7`, `/DEBUG` | on | off; 4.4.4 passes `/DEBUG:NONE` [S] |

Without our flags, `/DEBUG` would turn `/OPT:REF` and `/OPT:ICF` off. One difference
stays: our EXE names its PDB file in the debug directory. The tool must not use that.

Checked with normal builds of `s06_nested`, both versions, without symbols and without
flags of ours [W]:

- `.text` has the same size and instructions, and the function table is identical.
  Four `lea` instructions differ, only in their target: an empty runtime table
  in `.rdata` moved because the PDB entry is gone.
- `unwrap` and `passthrough` are merged at the same address, 0x3030 in 2.8.10 and
  0x9dc0 in 4.4.4.
- `.rdata` is 248 or 256 bytes smaller, the debug directory has only its POGO entry,
  and the constants blob is identical.

### Functions with identical code

MSVC gives such functions one address. Seen in both versions [W]:

- `unwrap` and `passthrough` in `s06_nested.py`, which are there to test this
- `_repr_html_` and `str` in the `tabulate` library

No single name is right for such an address. The tool picks none: it marks the
address as SHARED, writes all candidate names in the comment and never uses CONFIRMED
there.

Most functions cannot merge, even with the same source text. `Shape.area_label` and
`Shape.perimeter_label` have the same size and instructions, but each refers to its
own code object and frame cache, so the machine code differs [W]. Only functions that
use no module data can merge.

GCC keeps a separate copy at its own address instead [W].

### Reading the truth from MinGW64 builds

Nuitka edits the resources after linking, and that breaks the symbol table pointer of
the EXE. Our build saves the linker output first and strips at the point where a
normal build does. The two files have the same code and data.

Function addresses need DWARF and the symbol table together. In 4.4.4, the symbol
table lacks many local functions, and DWARF lacks functions that GCC replaced with a
copy. `tests/tools/truth.py` reads both and fails if they disagree.

MinGW64 cannot be used with Python 3.13 or later in 4.4.4, so 3.12 is the newest
Python version that covers both compilers [S].

## 8. Rules for the parser

### Which version

The version is decided from evidence before any constant is decoded. If the evidence
is not conclusive, both layouts are tried on the whole blob:

| Layouts that pass every check | Result |
|---|---|
| exactly one | that layout is used |
| both, or none | see below |

A damaged file fails both layouts, although most of its blocks are fine. So the blocks
decide: a block that only one layout can read is a vote for it. If all votes go to one
layout, it is used, and the damaged blocks are reported. With no votes or with votes
for both, the result is AMBIGUOUS, and only constants that are equal in both layouts
are given.

### When a blob is CONFIRMED

**2.8.10:** the stored size is right and the CRC-32 is right.

**4.4.4** has no checksum. All three of these must hold:

1. Every block is read without a bounds error, up to the last byte of the blob.
2. In every block, exactly `count` constants are decoded and the next byte is the
   end mark at the position given by `size`.
3. The block names equal the names passed to the loader calls in the code.

If any of them is missing or cannot be checked, the result is LIKELY.

Check 2 uses only the blob. A real file comes without generated C code, so the
parser may never depend on it. In section 5 the C code was used only to verify this
description.

The core has no disassembler, so it can only check 1 and 2. Point 3 needs the
Ghidra side. A core result for 4.4.4 therefore starts as LIKELY.

The blob has no stored length in 4.4.4, so its end is where the next bytes no longer
form a block. In all 10 builds, the blob is followed by zero bytes up to the next
multiple of 8, and then directly by unrelated data such as pointers or strings [W].
On Linux, the bytes after the blob can be anything [O]. An all-zero start gives a block of size 0, and a block
has at least 3 bytes. Other data could still look like a block by chance, so check 3
also guards the end.

## 9. Onefile programs

A onefile program is a loader with the files of the real program behind each other. One real program per
version was built, with MSVC, Python 3.12.10 and default settings [W]. The rest was read in the source.
All numbers are little-endian. All names are UTF-16 with a 16-bit zero at the end, with `\` between folders.

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Place | resource `RT_RCDATA` (10), id 27 [W] | COFF object in `.rdata`, 16-byte aligned [W] |
| Start | `KAY` with zstd [W], `KAX` without [S] | `u64 table size`, `u64 body size` [W] |
| List of files | before the content of each file, inside the zstd stream [W] | one table, never compressed [W] |
| Compression | one zstd stream for everything after the 3 letters [W] | one zstd stream, the body [W] |
| End | an empty name [W] | flag 4 in the last entry of the table [W] |
| After the end | zero bytes up to a multiple of 8, then `u64` size of all bytes before it [W] | the same [W] |

One file in 2.8.10, and one entry of the table in 4.4.4, where the body has only the contents in the same order:

```
2.8.10   name, u64 size, [u32 crc32], content
4.4.4    u32 flags, [u32 crc32], u64 size, name
```

- The CRC-32 of the content is there only if the program keeps its files between runs [S]. By default it
  does not, and both real programs have none [W]. A checksum of 0 is stored as 1 [S].
- **Nothing says if there are checksums.** The program itself is the first file [W], so in 2.8.10 its PE header
  shows where the content starts. In 4.4.4 only one of the two readings ends exactly at the end of the table.
- The zstd streams have no checksum and no content size, and need a window of 2^27 bytes [W].
- Flags in 4.4.4: 1 executable, 2 symbolic link with its target after the name, 4 last entry [S]. The loader
  for Windows stops at a link [S]. In the real program only 4 is used, once [W].
- 4.4.4 has no sign at the start of the payload. It is found by its two sizes, a table that ends exactly
  where the first one says, and the total size after it. In 30 normal programs nothing looks like this [W].
- 4.4.4 can also put the payload behind the last section, for very large programs or with
  `--onefile-resource-mode=overlay` [S].

The real programs hold 6 files each: the program as a DLL, `python312.dll`, two `.pyd` files and two
runtime DLLs. The constants of the extracted DLL are the same as in a normal build of the same source, 461 in
2.8.10 and 482 in 4.4.4, and the whole blob is equal byte for byte [W]. The other 5 files have the right PE
checksum, which their makers stored [W].

Without checksums, a changed byte inside a file cannot be noticed if the stream can still be read. In 2.8.10
a wrong size can also move the start of the next name to the end of a file [W].

UNVERIFIED, tested only with payloads that our tests make from this description: no compression, checksums,
and a payload behind the sections. Not supported: `--onefile-as-archive` of 2.8.10, which compresses each file
alone, and debug builds of 4.4.4, which start with `KAYKAY!` [S].

Without compression, the constants of the program inside can be read without unpacking. This too was
tried only with payloads that we made.

## 10. Open points

- UNVERIFIED: `M` with other values than 0 and 6, the code flag 0x20000 and the future
  flags other than annotations, and the tag `C` of 2.8.10, which its default settings
  never write. The parser reads the first two and stops at the last.
- A changed letter inside a 4.4.4 blob cannot be noticed, because nothing checks it.
- UNVERIFIED: `e` and `R` in 4.4.4 need a Python version with a builtin `frozendict`, which 3.12
  does not have.
- ClangCL builds and other values of `NUITKA_RESOURCE_MODE`.
- Programs for macOS made with Apple's tools, and onefile programs for Linux and macOS.
- With Python 3.11.9 and 3.13.17, one program was built per Nuitka version, with MSVC. All its constants
  were read correctly without a change to the parser. Other Python versions were not tried.
