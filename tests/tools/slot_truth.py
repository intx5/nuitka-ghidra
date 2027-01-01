"""The real address of each module's constant table, from the symbols of a build.

Nothing here comes from our own code: MSVC tables are read from the PDB, where every
module is its own object file, and all others from DWARF or the symbol table.
"""

import json
import re
import subprocess

import pefile

import artifact

_PDB_MODULE = re.compile(r"^\s*Mod \d+ \| `(.*)`")
_TABLES = ("mod_consts", "global_constants", "bytecode_data")
_PDB_DATA = re.compile(r"S_[LG]DATA32 .*`(mod_consts|global_constants|bytecode_data)`")
_PDB_PLACE = re.compile(r"addr = (\d+):(\d+)")


def _module(table, file):
    """Name of the block that a table belongs to, given its object or source file."""
    if table != "mod_consts":
        return {"global_constants": "", "bytecode_data": ".bytecode"}[table]
    name = re.split(r"[\\/]", file)[-1].rsplit(".", 1)[0]
    return name[len("module."):] if name.startswith("module.") else None


def _lines(*command):
    return subprocess.run(command, capture_output=True, text=True, errors="replace", check=True).stdout.splitlines()


def from_pdb(pdb, pe):
    found, file, wanted = {}, None, None
    for line in _lines("llvm-pdbutil", "dump", "--symbols", str(pdb)):
        if match := _PDB_MODULE.match(line):
            file = match[1]
        elif match := _PDB_DATA.search(line):
            wanted = match[1]
        elif wanted and (match := _PDB_PLACE.search(line)):
            rva = pe.sections[int(match[1]) - 1].VirtualAddress + int(match[2])
            module = _module(wanted, file)
            assert module is not None and found.get(module, rva) == rva, (file, wanted)
            found[module] = rva
            wanted = None
    for line in _lines("llvm-pdbutil", "dump", "--globals", str(pdb)):
        if match := _PDB_DATA.search(line):
            wanted = match[1]
        elif wanted and (match := _PDB_PLACE.search(line)):
            if wanted == "global_constants":
                found[""] = pe.sections[int(match[1]) - 1].VirtualAddress + int(match[2])
            wanted = None
    return found


def from_gcc(program, base):
    """LTO merges the object files, so the module is the source file that declares the table."""
    entries, entry = {}, {}
    for line in _lines("llvm-dwarfdump", "--debug-info", str(program)):
        if match := re.match(r"0x([0-9a-f]+):\s+(?:DW_TAG_(\w+)|NULL)", line):
            entry = {}
            if match[2] == "variable":
                entries[int(match[1], 16)] = entry
        elif match := re.match(r'\s+DW_AT_(name|decl_file)\s+\("(.*)"\)', line):
            entry[match[1]] = match[2]
        elif match := re.match(r"\s+DW_AT_(?:abstract_origin|specification)\s+\(0x([0-9a-f]+) ", line):
            entry["origin"] = int(match[1], 16)
        elif match := re.match(r"\s+DW_AT_location\s+\(DW_OP_addr 0x([0-9a-f]+)\)", line):
            entry["address"] = int(match[1], 16)
    found = {}
    for entry in entries.values():
        if "address" not in entry:
            continue
        described = entry
        while "name" not in described and described.get("origin") in entries:  # the address can stand apart
            described = {**entries[described["origin"]], **{k: v for k, v in described.items() if k == "decl_file"}}
        if described.get("name") in _TABLES:
            module, rva = _module(described["name"], described["decl_file"]), entry["address"] - base
            assert module is not None and found.get(module, rva) == rva, entry
            found[module] = rva
    return found


def tables(folder):
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    symbols = folder / "truth" / manifest["same_build"]["symbols"]
    program = artifact.test_file(folder)
    if symbols.suffix != ".pdb":
        return from_gcc(symbols, artifact.image_base(program))
    with pefile.PE(str(program), fast_load=True) as pe:
        return from_pdb(symbols, pe)
