"""Build tiny ELF and Mach-O files for tests. They are never run."""

import struct

X86_64, ARM64, ARM = 62, 183, 40  # e_machine
CPU_X86_64, CPU_ARM64 = 0x1000007, 0x100000C
PAGE = 0x1000


def _pages(size):
    return -(-size // PAGE) * PAGE


def make_elf(rodata=b"\0" * 16, text=b"\xc3" * 16, writable=b"\0" * 16, machine=X86_64, base=0, bss=0, sections=True):
    """One segment for the headers, .text at 0x1000, then .rodata, then .data and .bss, in pages of their own.

    Without `sections`, the file has no section headers, as after "sstrip".
    """
    wide = machine != ARM
    parts, at = [], PAGE
    for name, flags, data, extra in ((b".text", 5, text, 0), (b".rodata", 4, rodata, 0), (b".data", 6, writable, bss)):
        parts.append((name, flags, data, at, len(data) + extra))
        at += _pages(max(len(data) + extra, 1))
    body = bytearray(PAGE)
    for _, _, data, address, _ in parts:
        body.extend(bytes(address - len(body)) + data)
    names = b"\0.text\0.rodata\0.data\0.bss\0.shstrtab\0"
    names_at = len(body)
    body += names + bytes(-len(names) % 8)
    table_at, count = len(body), 0
    if sections:
        rows = [(0, 0, 0, 0, 0, 0)]
        rows += [(names.index(name + b"\0"), 1, {5: 6, 4: 2, 6: 3}[flags], base + address, address, len(data))
                 for name, flags, data, address, _ in parts]
        if bss:
            end = parts[-1][3] + len(writable)
            rows.append((names.index(b".bss\0"), 8, 3, base + end, end, bss))
        rows.append((names.index(b".shstrtab"), 3, 0, 0, names_at, len(names)))
        for name, kind, flags, address, offset, size in rows:
            body += struct.pack("<IIQQQQIIQQ" if wide else "<10I", name, kind, flags, address, offset, size, 0, 0, 1, 0)
        count = len(rows)
    header = b"\x7fELF" + bytes([2 if wide else 1, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", 2 if base else 3, machine, 1, base + PAGE,
                          64 if wide else 52, table_at if sections else 0, 0, 64 if wide else 52, 56 if wide else 32,
                          len(parts) + 1, 64 if wide else 40, count, count - 1 if count else 0)
    for _, flags, data, address, memory in [(b"", 4, bytes(PAGE), 0, PAGE), *parts]:
        if wide:
            header += struct.pack("<IIQQQQQQ", 1, flags, address, base + address, base + address, len(data), memory, PAGE)
        else:
            header += struct.pack("<8I", 1, address, base + address, base + address, len(data), memory, flags, PAGE)
    body[:len(header)] = header
    return bytes(body)


def make_macho(const=b"\0" * 16, text=b"\xc3" * 16, writable=b"\0" * 16, cpu=CPU_ARM64, more=(), base=0x100000000, bss=0):
    """__TEXT with __text and __const, __DATA with __data and __bss, then one segment for each (name, data) of `more`."""
    text_at = 0x1000
    const_at = text_at + _pages(len(text))
    at = const_at + _pages(len(const))
    segments = [(b"__TEXT", 5, 0, at, [(b"__text", text, text_at, 0x80000400), (b"__const", const, const_at, 0)])]
    size = _pages(len(writable) + bss)
    inside = [(b"__data", writable, at, 0)] + ([(b"__bss", bss, at + len(writable), 1)] if bss else [])
    segments.append((b"__DATA", 3, at, size, inside))
    at += size
    for name, data in more:
        segments.append((name, 1, at, _pages(len(data)), [(name, data, at, 0)]))
        at += _pages(len(data))
    commands, body = b"", bytearray(at)
    for name, protection, start, size, inside in segments:
        commands += struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * len(inside), name, base + start, size, start, size, 7,
                                protection, len(inside), 0)
        for section, data, address, flags in inside:
            empty = isinstance(data, int)
            commands += struct.pack("<16s16sQQIIIIIIII", section, name, base + address, data if empty else len(data),
                                    0 if empty else address, 3, 0, 0, flags, 0, 0, 0)
            if not empty:
                body[address:address + len(data)] = data
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, 2, len(segments), len(commands), 0x85, 0)
    body[:len(header + commands)] = header + commands
    return bytes(body)


def make_universal(*programs):
    """One file with a Mach-O program for every architecture."""
    out = bytearray(struct.pack(">II", 0xCAFEBABE, len(programs)))
    at = PAGE
    for cpu, program in programs:
        out += struct.pack(">IIIII", cpu, 0, at, len(program), 12)
        at += _pages(len(program))
    for _, program in programs:
        out += bytes(-len(out) % PAGE) + program
    return bytes(out)
