"""Build tiny PE files for tests. They hold data only and are never run."""

import struct
import zlib


def block(name, count, body):
    data = struct.pack("<H", count) + body + b"."
    return name.encode() + b"\0" + struct.pack("<I", len(data)) + data


def with_header(chain):
    return struct.pack("<II", zlib.crc32(chain), len(chain)) + chain


def _resources(items, rva):
    """One directory level for the type, one for the id, one for the language."""
    count = len(items)
    types, ids, languages = 16 + 8 * count, 24 * count, 24 * count
    entries = types + ids + languages
    out = bytearray(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, count))
    for number, (kind, _, _) in enumerate(items):
        out += struct.pack("<II", kind, 0x80000000 | (types + 24 * number))
    for number, (_, identifier, _) in enumerate(items):
        out += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        out += struct.pack("<II", identifier, 0x80000000 | (types + ids + 24 * number))
    for number in range(count):
        out += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        out += struct.pack("<II", 0, entries + 16 * number)
    offset = entries + 16 * count
    payload = bytearray()
    for _, _, data in items:
        out += struct.pack("<IIII", rva + offset + len(payload), len(data), 0, 0)
        payload += data + bytes(-len(data) % 16)
    return bytes(out + payload)


def make_pe(rdata=b"\0" * 16, resources=(), machine=0x8664, text=b"\xc3" * 16, writable=b""):
    """`resources` is a list of (type, id, data). The sections follow each other from 0x1000."""
    align = 0x200
    sections = [(b".text", text, 0x60000020), (b".rdata", rdata, 0x40000040)]
    if writable:
        sections.append((b".data", writable, 0xC0000040))
    if resources:
        sections.append((b".rsrc", None, 0x40000040))
    plus = machine != 0x14C
    optional = 240 if plus else 224
    headers = 0x40 + 24 + optional + 40 * len(sections)
    raw, rva = -(-headers // align) * align, 0x1000
    table, body, directory = b"", b"", (0, 0)
    for name, data, flags in sections:
        if data is None:
            data = _resources(resources, rva)
            directory = (rva, len(data))
        padded = data + bytes(-len(data) % align)
        table += struct.pack(
            "<8sIIIIIIHHI", name, len(data), rva, len(padded), raw, 0, 0, 0, 0, flags
        )
        body += padded
        raw += len(padded)
        rva += -(-max(len(data), 1) // 0x1000) * 0x1000
    header = struct.pack("<HBBIIIII", 0x20B if plus else 0x10B, 14, 0, 0, 0, 0, 0x1000, 0x1000)
    header += struct.pack("<Q", 0x140000000) if plus else struct.pack("<II", 0, 0x400000)
    header += struct.pack("<IIHHHHHHIIIIHH", 0x1000, align, 6, 0, 0, 0, 6, 0, 0, rva, 0x400, 0, 3, 0)
    header += (struct.pack("<QQQQ", *[0x1000] * 4) if plus else struct.pack("<IIII", *[0x1000] * 4))
    header += struct.pack("<II", 0, 16)
    directories = [(0, 0)] * 16
    directories[2] = directory
    header += b"".join(struct.pack("<II", *entry) for entry in directories)
    assert len(header) == optional
    front = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\0\0"
    front += struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, optional, 0x22) + header + table
    return front + bytes(-len(front) % align) + body


def pe_28(chain):
    return make_pe(resources=[(10, 3, with_header(chain))])


def pe_44(chain, after=struct.pack("<QQ", 0x14000A000, 0xFFFFFFFFFFFFFFFF)):
    """Blob in .rdata, then padding, a pointer and the names the loader uses."""
    names, position = [], 0
    while position < len(chain):
        end = chain.index(b"\0", position)
        names.append(chain[position:end])
        position = end + 5 + struct.unpack_from("<I", chain, end + 1)[0]
    strings = b"\0" + b"\0".join(names) + b"\0"
    return make_pe(rdata=b"\xff" * 16 + chain + bytes(-len(chain) % 8) + after + strings)


def loading_program(chain, calls, header=False, table_bytes=0x800, rbx=(), between=b"", before_call=b""):
    """A program whose entry function loads the blocks like Nuitka's code does.

    `calls` is a list of (name, table, function): the table is an offset in .data, an
    absolute RVA as ("rva", n), None for a register, or ("const", n) and ("variable", n)
    for a pointer to offset n that lies in read-only or in writable memory; the function is 0 or 1, for one of
    two possible loaders. RBX gets the addresses of the tables in `rbx`, one after the other,
    and `between` is code that follows; `before_call` is code between arguments and call.
    Returns the file and the RVA of .data.
    """
    strings, places = bytearray(b"\xff" * 8 + b"\0"), {}
    for name, _, _ in calls:
        if name is not None and name not in places:
            places[name] = len(strings)
            strings += name.encode() + b"\0"
    strings += bytes(-len(strings) % 16)
    blob = b"" if header else chain
    rdata = bytes(strings) + blob + bytes(-len(blob) % 8) + struct.pack("<QQ", 0x14000A000, 2**64 - 1)
    rdata_rva = 0x2000
    data_rva = rdata_rva + -(-(len(rdata) + 8 * len(calls)) // 0x1000) * 0x1000
    data = bytearray(table_bytes)
    pointers = {}
    for number, (_, table, _) in enumerate(calls):
        if isinstance(table, tuple) and table[0] in ("const", "variable"):
            value = struct.pack("<Q", 0x140000000 + data_rva + table[1])
            if table[0] == "const":
                pointers[table] = rdata_rva + len(rdata)
                rdata += value
            else:
                pointers[table] = data_rva + len(data) - 8 * (number + 1)
                data[len(data) - 8 * (number + 1):len(data) - 8 * number] = value
    loaders = (0x1E00, 0x1F00)
    code = bytearray(b"\x53")  # push rbx

    def relative(opcode, target):
        code.extend(opcode)
        code.extend(struct.pack("<i", target - (0x1000 + len(code) + 4)))

    for table in rbx:
        relative(b"\x48\x8d\x1d", data_rva + table)
    code.extend(between)
    for name, table, function in calls:
        if name is None:
            code.extend(b"\x49\x89\xd8")  # mov r8, rbx
        else:
            relative(b"\x4c\x8d\x05", rdata_rva + places[name])
        if table is None:
            code.extend(b"\x48\x89\xda")  # mov rdx, rbx
        elif table in pointers:
            relative(b"\x48\x8b\x15", pointers[table])  # mov rdx, [pointer]
        else:
            relative(b"\x48\x8d\x15", table[1] if isinstance(table, tuple) else data_rva + table)
        code.extend(before_call)
        relative(b"\xe8", loaders[function])
        # Use the first slot: mov rcx, [table]; call the second loader-like function
        if isinstance(table, int):
            relative(b"\x48\x8b\x0d", data_rva + table)
    code.extend(b"\x5b\xc3")
    assert len(code) < 0xE00
    text = bytes(code).ljust(0xE00, b"\xcc") + b"\x48\x31\xc0\xc3".ljust(0x100, b"\xcc") + b"\x31\xc0\xc3".ljust(0x100, b"\xcc")
    resources = [(10, 3, with_header(chain))] if header else ()
    return make_pe(rdata=rdata, resources=resources, text=text, writable=bytes(data)), data_rva
