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


def loading_program(chain, calls, header=False, table_bytes=0x800, rbx=(), between=b"", before_call=b"", more=None,
                    entries=(), start=False, before_entries=b""):
    """A program whose entry function loads the blocks like Nuitka's code does.

    `calls` is a list of (name, table, function): the table is an offset in .data, an
    absolute RVA as ("rva", n), None for a register, or ("const", n) and ("variable", n)
    for a pointer to offset n that lies in read-only or in writable memory; the function is 0 or 1, for one of
    two possible loaders. RBX gets the addresses of the tables in `rbx`, one after the other
    (bytes there are other code in between),
    and `between` is code that follows; `before_call` is code between arguments and call.
    `more(relative, code, data_rva)` adds code at the end. `entries` are module names for which
    the end of .data gets a pointer to the name and one to the entry function. An entry can
    also be (name, index, size) of a module that is stored as bytecode. With `start`, they get
    another function, at 0x1B00, that calls the entry function. `before_entries` are the bytes before these pointers.
    Returns the file and the RVA of .data.
    """
    strings, places = bytearray(b"\xff" * 8 + b"\0"), {}
    for name, _, _ in calls:
        if name is not None and name not in places:
            places[name] = len(strings)
            strings += name.encode() + b"\0"
    for entry in entries:
        if isinstance(entry, tuple):
            places[entry[0]] = len(strings)
            strings += entry[0].encode() + b"\0"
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
        if isinstance(table, bytes):
            code.extend(table)
        else:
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
    for number, entry in enumerate(entries):
        name, *stored = entry if isinstance(entry, tuple) else (entry, 0, 0)
        struct.pack_into("<QQII", data, len(data) - 32 * (number + 1), 0x140000000 + rdata_rva + places[name],
                         0 if isinstance(entry, tuple) else 0x140001B00 if start else 0x140001000, *stored)
    if before_entries:
        end = len(data) - 32 * len(entries)
        data[end - len(before_entries):end] = before_entries
    if more:
        more(relative, code, data_rva)
    code.extend(b"\x5b\xc3")
    if start:
        # The entry function above only becomes a helper that the real start function calls.
        assert len(code) <= 0xB00
        code.extend(b"\xcc" * (0xB00 - len(code)))
        code.extend(b"\x48\x83\xec\x28")
        relative(b"\xe8", 0x1000)
        code.extend(b"\x48\x83\xc4\x28\xc3")
    assert len(code) <= 0xC00
    stubs = b"".join((b"\xb8" + struct.pack("<I", n) + b"\xc3").ljust(16, b"\xcc") for n in range(28))
    only = b"\x48\x8d\x05" + struct.pack("<i", 0x1C00 + 16 * 27 - (0x1DC0 + 7)) + b"\x48\x89\x41\x48\xc3"  # stores the address
    stubs += only.ljust(16, b"\xcc") + b"".join((b"\xb8" + struct.pack("<I", n) + b"\xc3").ljust(16, b"\xcc") for n in (1, 2, 3))
    text = bytes(code).ljust(0xC00, b"\xcc") + stubs + b"\x48\x31\xc0\xc3".ljust(0x100, b"\xcc") + b"\x31\xc0\xc3".ljust(0x100, b"\xcc")
    resources = [(10, 3, with_header(chain))] if header else ()
    return make_pe(rdata=rdata, resources=resources, text=text, writable=bytes(data)), data_rva


CREATE_ONE, CREATE_FUNCTION, CREATE_BODY, USE_CODE = 0x1DC0, 0x1DD0, 0x1DE0, 0x1DF0  # the last four stubs
ONLY_BODY = 27  # the body that CREATE_ONE knows
CREATE_SHORT, MAKE_CODE = 0x1CC0, 0x1CD0  # stubs 12 and 13


def body(number):
    """RVA of a small function that stands for compiled Python code."""
    return 0x1C00 + 16 * number


def other_function(relative, code, data_rva):
    """A call that also gets a function and a text, but creates nothing."""
    relative(b"\xe8", body(9))
    relative(b"\x48\x8d\x0d", body(9))
    relative(b"\x48\x8b\x15", data_rva + 0x100)
    code.extend(b"\x45\x31\xc0")
    relative(b"\xe8", body(10))


def inlined(code_slots, numbers, table=0x100):
    """Code for `more`: a function reads code objects and stores the addresses of bodies itself,
    as GCC does with the only generator of a program."""
    def more(relative, code, data_rva):
        for number in numbers:
            relative(b"\xe8", body(number))
        for slot in code_slots:
            relative(b"\x48\x8b\x15", data_rva + table + 8 * slot)
        for number in numbers:
            relative(b"\x48\x8d\x05", body(number))
            code.extend(b"\x48\x89\x44\x24\x08")
        relative(b"\xe8", body(20))
    return more


def assembled(objects, helper=None, table=0x100):
    """Code for `more` that fills the objects itself, as GCC does if it puts the creating function into its callers.

    An object is (offset of the code address, body number, name slot, qualname slot, code slot). Without a slot,
    the value is there, but not known. `helper` is the number of a body whose address every object gets, too.
    """
    def more(relative, code, data_rva):
        slot = lambda index: data_rva + table + 8 * index
        for number in sorted({item[1] for item in objects} | ({helper} - {None})):
            relative(b"\xe8", body(number))  # a plain call, so that Ghidra makes a function there
        for offset, number, name, qualname, constant in objects:
            relative(b"\x48\x8d\x1d", data_rva + 0x780)  # lea rbx, [an object]
            relative(b"\x48\x8b\x15", slot(constant))
            relative(b"\xe8", USE_CODE)
            text = lambda index: code.extend(b"\x49\x8b\x13") if index is None else relative(b"\x48\x8b\x15", slot(index))
            text(name)  # without a slot: mov rdx, [r11]
            code.extend(b"\x48\x89\x53\x18")  # mov [rbx + 0x18], rdx
            relative(b"\x48\x8d\x0d", body(number))
            code.extend(b"\x48\x89\x4b" + bytes([offset]))  # mov [rbx + offset], rcx
            code.extend(b"\x48\x89\x43\x30")  # mov [rbx + 0x30], rax
            text(qualname)
            code.extend(b"\x48\x89\x53\x28")
            if helper is not None:
                relative(b"\x48\x8d\x0d", body(helper))
                code.extend(b"\x48\x89\x4b\x60")  # mov [rbx + 0x60], rcx
            code.extend(b"\x31\xc9")  # or the next call would seem to get the address
        relative(b"\xe8", body(20))
    return more


def creating(creations, table=0x100):
    """Code for `more` that creates functions as Nuitka 4.4 does.

    A creation is (shape, body number or None, name slot, qualname slot or None, code slot or None).
    The shape "only" is a body for which the creating function was specialized by the compiler.
    The shape "short" is a body whose creating function gets no qualname, as GCC leaves it out if it is always
    NULL. The code can also be ("variable", offset in .data), as in Nuitka 2.8.
    """
    def more(relative, code, data_rva):
        slot = lambda index: data_rva + table + 8 * index
        for number in sorted({c[1] for c in creations if c[1] is not None}):
            relative(b"\xe8", body(number))  # a plain call, so that Ghidra makes a function there
        code.extend(b"\x48\x83\xec\x60")
        for shape, number, name, qualname, constant in creations:
            if constant is None:
                code.extend(b"\x31\xc0")
            elif isinstance(constant, tuple):
                relative(b"\x48\x8b\x05", data_rva + constant[1])
            else:
                relative(b"\x48\x8b\x15", slot(constant))
                relative(b"\xe8", USE_CODE)
            function = shape == "function"
            if shape == "short":
                code.extend(b"\x49\x89\xc1")  # r9
                relative(b"\x4c\x8b\x05", slot(name))
                relative(b"\x48\x8d\x0d", body(number))
                relative(b"\xe8", CREATE_SHORT)
                continue
            code.extend(b"\x49\x89\xc1" if function else b"\x48\x89\x44\x24\x20")  # r9 or [rsp + 0x20]
            relative(b"\x48\x8b\x15" if function else b"\x4c\x8b\x05", slot(name))  # rdx or r8
            if qualname is None:
                code.extend(b"\x45\x31\xc0" if function else b"\x45\x31\xc9")
            else:
                relative(b"\x4c\x8b\x05" if function else b"\x4c\x8b\x0d", slot(qualname))  # r8 or r9
            if shape == "only":
                relative(b"\xe8", CREATE_ONE)
                continue
            if number is None:
                code.extend(b"\x31\xc9")
            else:
                relative(b"\x48\x8d\x0d", body(number))
            relative(b"\xe8", CREATE_FUNCTION if function else CREATE_BODY)
        code.extend(b"\x48\x83\xc4\x60")
    return more


def making_code(objects, dropped=(), table=0x100):
    """Code for `more` that makes code objects when the module starts, as Nuitka 2.8 does.

    An object is (offset in .data, name slot, qualname slot, varnames slot, line, flags, argcount). `dropped` are the
    arguments that the function does not get, out of "freevars", "kwonly" and "posonly", as GCC leaves out arguments
    that are the same in all calls. What another call left in the places after them is still there then.
    """
    def more(relative, code, data_rva):
        slot = lambda index: data_rva + table + 8 * index
        number = lambda place, value: code.extend(b"\xc7\x44\x24" + bytes([place]) + struct.pack("<I", value))
        code.extend(b"\x48\x83\xec\x60")
        for place in (0x38, 0x40, 0x48):
            number(place, 1)
        relative(b"\xe8", USE_CODE)
        for variable, name, qualname, varnames, line, flags, argcount in objects:
            code.extend(b"\xba" + struct.pack("<I", line) + b"\x41\xb8" + struct.pack("<I", flags))
            relative(b"\x4c\x8b\x0d", slot(name))
            for place, index in ((0x20, qualname), (0x28, varnames)):
                relative(b"\x48\x8b\x05", slot(index))
                code.extend(b"\x48\x89\x44\x24" + bytes([place]))
            place = 0x30
            for argument, value in (("freevars", None), ("argcount", argcount), ("kwonly", 0), ("posonly", 0)):
                if argument in dropped:
                    continue
                if value is None:
                    code.extend(b"\x48\xc7\x44\x24" + bytes([place]) + bytes(4))
                else:
                    number(place, value)
                place += 8
            relative(b"\xe8", MAKE_CODE)
            relative(b"\x48\x89\x05", data_rva + variable)
        code.extend(b"\x48\x83\xc4\x60")
    return more
