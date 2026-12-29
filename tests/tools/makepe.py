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


def make_pe(rdata=b"\0" * 16, resources=(), machine=0x8664):
    """`resources` is a list of (type, id, data)."""
    align = 0x200
    sections = [(b".text", b"\xc3" * 16, 0x60000020), (b".rdata", rdata, 0x40000040)]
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
