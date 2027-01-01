"""Read the real address of every compiled Python function from a build artifact.

    python tests/tools/truth.py <artifact folder> [...]

MSVC addresses come from the PDB. MinGW64, Linux and macOS addresses need two sources, because each
lacks some functions: with link-time optimization the symbol table loses many local
functions, and DWARF has no entry for a function that GCC replaced with a copy of an
identical one. Where both know a name, they must agree.

Needs llvm-pdbutil, llvm-dwarfdump and llvm-nm. Nothing is executed.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import pefile

import artifact

PDB_PROC = re.compile(r"S_[LG]PROC32(?:_ID)? \[size = \d+\] `(.*)`")
PDB_ADDRESS = re.compile(r"addr = (\d+):(\d+), code size = (\d+)")
# GCC adds suffixes to local functions; ".cold" and ".part" are only fragments.
TABLE_FUNCTION = re.compile(
    r"^([0-9a-f]+) [tT] ([^.\s]+)((?:\.(?:lto_priv|constprop|isra)\.\d+)*)$"
)
DIE = re.compile(r"^0x[0-9a-f]+:\s+(DW_TAG_\w+|NULL)")
DWARF_NAME = re.compile(r'DW_AT_(?:name|abstract_origin|specification)\s+\(.*"(.*)"\)')
DWARF_LOW = re.compile(r"DW_AT_low_pc\s+\(0x([0-9a-f]+)\)")
DWARF_HIGH = re.compile(r"DW_AT_high_pc\s+\(0x([0-9a-f]+)\)")


def lines_of(*command: str) -> list[str]:
    result = subprocess.run(
        command, capture_output=True, text=True, errors="replace", check=True
    )
    return result.stdout.splitlines()


def from_pdb(pdb: Path, pe: pefile.PE) -> dict[str, set[tuple[int, int]]]:
    found = defaultdict(set)
    name = None
    for line in lines_of("llvm-pdbutil", "dump", "--symbols", str(pdb)):
        if match := PDB_PROC.search(line):
            name = match[1]
        elif name and (match := PDB_ADDRESS.search(line)):
            section = pe.sections[int(match[1]) - 1]
            found[name].add((section.VirtualAddress + int(match[2]), int(match[3])))
            name = None
    return found


def from_dwarf(program: Path, base: int) -> dict[str, set[tuple[int, int]]]:
    found = defaultdict(set)
    name = low = high = None
    inside = False
    for line in [*lines_of("llvm-dwarfdump", "--debug-info", str(program)), "0x0: NULL"]:
        if match := DIE.match(line):
            if inside and name and low is not None and high is not None:
                found[name].add((low - base, high - low))
            inside = match[1] == "DW_TAG_subprogram"
            name = low = high = None
        elif inside:
            if match := DWARF_NAME.search(line):
                name = name or match[1]
            elif match := DWARF_LOW.search(line):
                low = int(match[1], 16)
            elif match := DWARF_HIGH.search(line):
                high = int(match[1], 16)
    return found


def from_symbol_table(program: Path, base: int) -> dict[str, int]:
    found = {}
    for line in lines_of("llvm-nm", str(program)):
        if match := TABLE_FUNCTION.match(line):
            # Mach-O puts one more underscore in front of every name of C.
            name = match[2][1:] if program.suffix == ".dwarf" else match[2]
            found[name] = int(match[1], 16) - base
    return found


def from_gcc(program: Path, base: int) -> dict[str, set[tuple[int, int]]]:
    found = from_dwarf(program, base)
    for name, rva in from_symbol_table(program, base).items():
        if name not in found:
            found[name].add((rva, 0))  # the table does not know the size
        elif rva not in {known for known, _ in found[name]}:
            raise artifact.ArtifactError(f"DWARF and symbol table disagree on {name}")
    return found


def addresses(folder: Path) -> dict[str, set[tuple[int, int]]]:
    """Map every function name in the symbols to its (RVA, size) pairs."""
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    symbols = folder / "truth" / manifest["same_build"]["symbols"]
    program = artifact.test_file(folder)
    if symbols.suffix != ".pdb":
        return from_gcc(symbols, artifact.image_base(program))
    with pefile.PE(str(program)) as pe:
        return from_pdb(symbols, pe)


def summary(folder: Path) -> dict:
    known = addresses(folder)
    bodies = artifact.body_names(sorted((folder / "truth" / "build").glob("*.c")))
    shared = defaultdict(list)
    for name in bodies:
        for rva, _ in known.get(name, ()):
            shared[rva].append(name)
    return {
        "bodies": len(bodies),
        "with_address": sum(name in known for name in bodies),
        "without_address": [name for name in bodies if name not in known],
        "shared": {hex(rva): names for rva, names in shared.items() if len(names) > 1},
    }


if __name__ == "__main__":
    for argument in sys.argv[1:]:
        print(Path(argument).name, json.dumps(summary(Path(argument)), indent=1))
