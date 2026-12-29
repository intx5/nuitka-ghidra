# Nuitka constants format, as observed

This file describes how Nuitka stores constants and function names in compiled
programs, for the two versions this project supports:

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Commit | `1c471f6faa9038d08dafda9e6ce13c71eb0c90ea` | `9079954ec29f7ee1b6dc2a47f3f75413cb9e8fb4` |
| License | Apache-2.0 | AGPL-3.0 with a runtime exception |

All builds use Python 3.12. No Nuitka code is copied into this repository. For
4.x, the source was read only to learn the format.

## How sure each statement is

- **[S]** read in the Nuitka source of that version.
- **[L]** also seen in real bytes or generated C code from our own local builds:
  8 samples x 2 versions, on Linux, Python 3.12.16, GCC.
- **[W]** seen in our Windows x86-64 builds.

**There is no [W] evidence yet.** The Windows builds have not run. The blob is
written by the same Python code on every platform, but its place in the PE file
and the machine code around it are Windows-specific and are still [S] only.

## 1. Where the blob is

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Header | `u32 crc32`, `u32 size`, then blocks [L] | none, starts with the first block [L] |
| CRC-32 covers | everything after the 8-byte header [L] | not applicable |
| MSVC and MinGW64 default | resource type `RT_RCDATA` (10), id 3 [S] | COFF object linked into `.rdata`, 16-byte aligned [S] |
| Blob file in the build folder | `__constants.bin` [L] | `blobs/__constant.bin` [L] |

The change happened inside the 4.x series. Of the tags that were checked (2.0,
2.4.8, 2.8.10, 4.0, 4.0.8, 4.1.3, 4.2.2, 4.3.5, 4.4.4), the header and the
resource exist up to 4.0.8 and are gone from 4.1.3 on [S].

`NUITKA_RESOURCE_MODE` and ClangCL can select other placements [S], so a missing
resource does not prove that a 2.x file is not Nuitka. 4.4.4 also has an optional
mode with one separate blob per module and no name table
(`NUITKA_USE_DIRECT_CONSTANT_BLOBS`) [S]. It is off by default and unsupported.

## 2. Blocks

Both versions use the same block layout [L]:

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
by `size`; it never checks the end [S]. In all 16 local builds, following the
sizes ended exactly at the last byte of the blob, and every block ended in `.` [L].

Module names are not always real modules. With `multiprocessing`, both versions
add names such as `__parents_main__` and `multiprocessing-postLoad` [L].

## 3. Constant tags

Every constant starts with one tag byte. `varint` is little-endian base 128: seven
bits per byte, high bit set means more bytes follow.

The "Seen" column says whether the encoding was found byte for byte in both local
builds of a sample whose constant is known.

| Tag | Meaning | Data | Seen |
|---|---|---|---|
| `p` | the same object as the previous output slot | | yes |
| `n` `t` `F` | None, True, False | | yes |
| `T` `L` | tuple, list | varint length, items | yes |
| `P` | frozenset | varint length, items | yes |
| `S` | set | varint length, items | no |
| `D` | dict | length, all keys, all values | yes |
| `l` `q` | int >= 0, int < 0 | varint of the absolute value | yes |
| `g` `G` | large int >= 0, < 0 | varint part count, then 31-bit parts, most significant first, each a varint | yes |
| `f` | float | 8-byte little-endian double | yes |
| `Z` | special float | byte: 0 `0.0`, 1 `-0.0`, 2 nan, 3 -nan, 4 inf, 5 -inf | all but 2 |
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
| `M` | unnamed builtin type | 1 byte | no |
| `Q` | Ellipsis, NotImplemented, version info | 1 byte: 0, 1, 2 | no |
| `A` | generic alias | 2 constants | no |
| `H` | union type | 1 constant | no |
| `X` | raw data, the slot points to it | varint size, data | no |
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

### Differences in 4.4.4

| | 2.8.10 | 4.4.4 |
|---|---|---|
| Empty dict | `D 00` [L] | `U` [L] |
| Dict with n entries | `D n` [L] | `D n-1` [L] |
| Dict with only str keys | `D n` [L] | `N n-1` [L] |
| frozendict, with str keys | not present | `e n`, `R n` (n is not reduced) [S] |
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

In every module of all 16 local builds, N equals the `count` field of its block [L].

The table is filled once per module:

```
loadConstantsBlob(tstate, table, "module name")
```

The set of names in these calls equals the set of block names in 16 of 16 local
builds [L]. That gives the link from a block to a table address in a stripped file.
Shared constants use the name `""`, bytecode uses `".bytecode"`.

## 6. Function names

Functions are created in `MAKE_FUNCTION_...` helpers [L]:

```
Nuitka_Function_New(body, name, qualname, code_object, defaults, kw_defaults,
                    annotations, module, doc, closure, closure_count)
```

4.4.4 adds a twelfth argument, `type_params`. `name` and `qualname` are loaded from
the module table, so they connect `body` to its Python name.

- `qualname` is NULL when it equals `name` [L].
- `body` is NULL when the function only returns a constant [L]. Such a function has
  **no code of its own in the program**. The helper then calls
  `Nuitka_Function_EnableConstReturn...`, or nothing when the constant is None. The
  name can be listed, but there is no function to rename. `Rectangle.unit_name` in
  `s01_class.py` is an example. Reports show these functions as a separate number.
  The 80 % naming goal counts only functions that have code at an address.
- Generators, coroutines and async generators have a second body that holds the
  real code. It is passed to `Nuitka_Generator_New`, `Nuitka_Coroutine_New` or
  `Nuitka_Asyncgen_New`, together with its names.

The C name spells `$` as `$$36$` in 2.8.10 and as `$` in 4.4.4 [L]:

```
2.8.10  impl___main__$$36$$$36$$$36$function__10_deep_method
4.4.4   impl___main__$$$function__10_deep_method
```

## 7. Compiler differences

All of this is [S] or compiler documentation until the Windows builds have run.

| | MSVC | MinGW64 |
|---|---|---|
| Compiler | Visual Studio 2022 on the build machine | GCC 15.1.0 (2.8.10) or 15.2.0 (4.4.4), downloaded by Nuitka |
| Blob, 2.8.10 | `RT_RCDATA` 3 | `RT_RCDATA` 3 |
| Blob, 4.4.4 | COFF object, `.rdata` | COFF object, `.rdata` |
| Symbols with `--unstripped` | separate PDB file | inside the EXE |
| Link-time optimization | on by default | to be measured |
| Identical functions | may share one address (`/OPT:ICF`) | to be measured |

Consequences:

- `createModuleConstants` and `MAKE_FUNCTION_...` may be inlined. The tool must look
  for the calls, not for these helper functions.
- With `/OPT:ICF`, two Python functions with the same machine code can have one
  address. No single name is then right. The tool picks none: it marks the address
  as SHARED, writes all candidate names in the comment and never uses CONFIRMED
  there. `Shape.area_label` and `Shape.perimeter_label` test this.
- `--unstripped` adds `/DEBUG`, which turns `/OPT:REF` and `/OPT:ICF` off. The test
  builds switch both on again, to stay close to a normal release build.
- MinGW64 cannot be used with Python 3.13 or later in 4.4.4, so 3.12 is the newest
  Python version that covers both compilers.

## 8. Rules for the parser

### Which version

The version is decided from evidence before any constant is decoded. If the evidence
is not conclusive, both layouts are tried on the whole blob:

| Layouts that pass every check | Result |
|---|---|
| exactly one | that layout is used |
| both, or none | stop and report AMBIGUOUS |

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
form a block. Whether padding or other data in `.rdata` can look like a further
block is an open point.

## 9. Open points for the Windows builds

- Place of the blob in the PE file for both versions and both compilers.
- What follows the blob in `.rdata` in 4.4.4.
- Whether the loader is always a normal call, or is inlined or cloned.
- How the arguments of `Nuitka_Function_New` appear in optimized code.
- How many functions `/OPT:ICF` really merges.
- Tags without a "yes" in section 3.
