"""The value of registers and stack slots before a call, on small pieces of machine code."""

import os
import struct
import tempfile
from pathlib import Path

import pytest

from makeelf import ARM64, make_elf
from makepe import make_pe

pyghidra = pytest.importorskip("pyghidra")
if not os.environ.get("GHIDRA_INSTALL_DIR"):
    pytest.skip("GHIDRA_INSTALL_DIR is not set", allow_module_level=True)

TEXT, RDATA, DATA, CALLEE = 0x1000, 0x2000, 0x3000, 0xF00
BASE = 0x140000000


def rip(opcode, target, at, more=b""):
    """An instruction with a RIP-relative operand, placed at offset `at` of the code."""
    end = TEXT + at + len(opcode) + 4 + len(more)
    return opcode + struct.pack("<i", target - end) + more


class Code:
    """Machine code that grows piece by piece; `call()` ends with the call that is looked at."""

    def __init__(self):
        self.bytes = b""

    def raw(self, text):
        self.bytes += bytes.fromhex(text)
        return self

    def rip(self, opcode, target, more=b""):
        self.bytes += rip(bytes.fromhex(opcode), target, len(self.bytes), more)
        return self

    def call(self):
        self.at = TEXT + len(self.bytes)
        return self.rip("e8", TEXT + CALLEE)


CASES = {
    "address": (Code().rip("488d0d", TEXT + CALLEE).call().raw("c3"), "RCX", ("num", BASE + TEXT + CALLEE)),
    "slot": (Code().rip("488b15", DATA + 0x20).call().raw("c3"), "RDX", ("load", BASE + DATA + 0x20)),
    "zero": (Code().raw("4531c0").call().raw("c3"), "R8", ("num", 0)),
    "number": (Code().raw("ba1c000000").call().raw("c3"), "RDX", ("num", 28)),
    "constant pointer": (Code().rip("488b15", RDATA + 8).call().raw("c3"), "RDX", ("num", BASE + DATA)),
    # GCC: lea rsi, [table]; mov r8, [rsi + 0xf8]
    "base and offset": (Code().raw("5653").rip("488d35", DATA).raw("4c8b86f8000000").call().raw("5b5ec3"), "R8",
                        ("load", BASE + DATA + 0xF8)),
    # mov rdi, [slot]; call; mov rdx, rdi
    "kept over a call": (Code().raw("574883ec20").rip("488b3d", DATA + 8).rip("e8", TEXT + CALLEE).raw("4889fa")
                         .call().raw("4883c4205fc3"), "RDX", ("load", BASE + DATA + 8)),
    "lost in a call": (Code().rip("488b15", DATA).rip("e8", TEXT + CALLEE).call().raw("c3"), "RDX", None),
    "result of a call": (Code().rip("e8", TEXT + CALLEE).raw("4989c1").call().raw("c3"), "R9",
                         ("call", BASE + TEXT)),
    # mov rax, [slot]; mov [rsp + 0x28], rax
    "stack": (Code().raw("4883ec58").rip("488b05", DATA + 0x10).raw("4889442428").call().raw("4883c458c3"), 0x28,
              ("load", BASE + DATA + 0x10)),
    # mov r11, rsp; push rsi; sub rsp, 0x50; mov rax, [slot]; mov [r11 - 0x38], rax
    "stack through R11": (Code().raw("4c8bdc564883ec50").rip("488b05", DATA).raw("498943c8").call()
                          .raw("4883c4505ec3"), 0x20, ("load", BASE + DATA)),
    "stack number": (Code().raw("4883ec5848c744243000000000").call().raw("4883c458c3"), 0x30, ("num", 0)),
    # xor esi, esi; mov dword [rsp + 0x38], esi
    "stack from half a register": (Code().raw("564883ec5031f689742438").call().raw("4883c4505ec3"), 0x38, ("num", 0)),
    "stack from half an address": (Code().raw("564883ec50").rip("488d35", DATA).raw("89742438").call()
                                   .raw("4883c4505ec3"), 0x38, None),
    "half a register": (Code().raw("31c089c2").call().raw("c3"), "RDX", ("num", 0)),
    # mov rbp, rsp; sub rsp, 0x40; mov [rbp - 0x40], rax
    "stack through RBP": (Code().raw("554889e54883ec40").rip("488b05", DATA).raw("488945c0").call().raw("c9c3"), 0,
                          ("load", BASE + DATA)),
    # the same, but with and rsp, -16
    "aligned stack": (Code().raw("554889e54883ec404883e4f0").rip("488b05", DATA).raw("488945c0").call().raw("c9c3"), 0, None),
    # mov rbp, rsp; sub rsp, rcx; lea rsp, [rbp - 0x40]
    "stack after an unknown size": (Code().raw("554889e54829cc488d65c0").rip("488b05", DATA).raw("48890424").call().raw("c9c3"),
                                    0, ("load", BASE + DATA)),
    "unknown place on the stack": (Code().raw("554889e54829cc").rip("488b05", DATA).raw("48890424").call().raw("c9c3"), 0, None),
    # test ecx, ecx; jz over; both ways give the same value
    "two ways, one value": (Code().rip("488b15", DATA).raw("85c97407").rip("488b15", DATA).call().raw("c3"), "RDX",
                            ("load", BASE + DATA)),
    "two ways, two values": (Code().rip("488b15", DATA).raw("85c97407").rip("488b15", DATA + 8).call().raw("c3"),
                             "RDX", None),
    "conditional move": (Code().rip("488b15", DATA).raw("4885c9480f44d1").call().raw("c3"), "RDX", None),
    "changed in place": (Code().rip("488d15", DATA).raw("48c1e203").call().raw("c3"), "RDX", None),
    "changed by a string instruction": (Code().rip("488d3d", DATA).raw("f348ab4889fa").call().raw("c3"), "RDX", None),
    "changed by a division": (Code().rip("488d15", DATA).raw("48f7f1").call().raw("c3"), "RDX", None),
    "low half replaced": (Code().rip("488d15", DATA).raw("89ca").call().raw("c3"), "RDX", None),
    "argument of the function": (Code().call().raw("c3"), "RCX", None),
    # l: call; mov rdx, rbx; inc rbx; jmp l
    "loop": (Code().raw("5348ffc3").raw("4889da").call().raw("ebf3"), "RDX", None),
}


ELF_BASE = 0x100000  # where Ghidra puts a program that can be loaded anywhere

# Linux and macOS on x86-64: RDI, RSI, RDX, RCX, R8, R9, then the stack from [rsp]; GCC writes it with PUSH.
SYSTEM_V = {
    "pushed slot": (Code().raw("4883ec08").rip("488b05", DATA + 8).raw("506a07").call().raw("4883c418c3"), 8,
                    ("load", ELF_BASE + DATA + 8)),
    "pushed number": (Code().raw("4883ec08").rip("488b05", DATA + 8).raw("506a07").call().raw("4883c418c3"), 0, ("num", 7)),
    "pushed memory": (Code().raw("4883ec08").rip("ff35", DATA + 8).call().raw("4883c410c3"), 0,
                      ("load", ELF_BASE + DATA + 8)),
    "RSI is lost in a call": (Code().rip("488b35", DATA).rip("e8", TEXT + CALLEE).call().raw("c3"), "RSI", None),
    "RBX is kept over a call": (Code().raw("53").rip("488d1d", DATA).rip("e8", TEXT + CALLEE).raw("4889de").call().raw("5bc3"),
                                "RSI", ("num", ELF_BASE + DATA)),
    "all arguments on the stack": (Code().rip("e8", TEXT + CALLEE).raw("6a006a006a026a00").call().raw("4883c420c3"), "stored",
                                   {0: "push", 8: "push", 0x10: "push", 0x18: "push"}),
    "one argument on the stack": (Code().raw("53").rip("e8", TEXT + CALLEE).raw("4883ec086a02").call().raw("4883c4105bc3"),
                                  "stored", {0: "push"}),
    # The second number can be a register that the function saves.
    "no call before": (Code().raw("536a02").call().raw("585bc3"), "stored", None),
}


class ArmCode:
    """ARM64 code out of instruction words, written as the assembler writes their bytes."""

    def __init__(self):
        self.bytes = b""

    def raw(self, *words):
        self.bytes += bytes.fromhex("".join(words))
        return self

    def other_call(self):
        distance = CALLEE - len(self.bytes)
        self.bytes += struct.pack("<I", 0x94000000 | distance // 4)
        return self

    def call(self):
        self.at = TEXT + len(self.bytes)
        return self.other_call()


RET, NOP = "c0035fd6", "1f2003d5"
DATA_X0, DATA_X1, DATA_X8 = "000000d0", "010000d0", "080000d0"  # adrp x0, x1 or x8, page of .data
ENTER, LEAVE = "ff0301d1", "ff030191"  # sub or add sp, sp, #0x40
SAVE, RESTORE = ("fd7bbca9", "f30b00f9"), ("f30b40f9", "fd7bc4a8")  # with x29, x30 and x19
SLOT, TABLE = ("load", ELF_BASE + DATA + 0x28), ("num", ELF_BASE + DATA + 0x40)

ARM = {
    "address": (ArmCode().raw(DATA_X0, "00800091").call().raw(RET), "x0", ("num", ELF_BASE + DATA + 0x20)),
    "address over another register": (ArmCode().raw(DATA_X8, "01010191").call().raw(RET), "x1", TABLE),
    "address in one instruction": (ArmCode().raw("00010010", NOP).call().raw(RET), "x0", ("num", ELF_BASE + TEXT + 0x20)),
    "address of a later page": (ArmCode().raw(DATA_X0, "00044091").call().raw(RET), "x0", ("num", ELF_BASE + DATA + 0x1000)),
    "slot": (ArmCode().raw(DATA_X8, "011540f9").call().raw(RET), "x1", SLOT),
    "near slot": (ArmCode().raw(struct.pack("<I", 0x58000001 | (DATA + 0x28 - TEXT) // 4 << 5).hex()).call().raw(RET), "x1", SLOT),
    "slot without offset": (ArmCode().raw(DATA_X8, "010140f9").call().raw(RET), "x1", ("load", ELF_BASE + DATA)),
    "first of a pair": (ArmCode().raw(DATA_X8, "020d43a9").call().raw(RET), "x2", ("load", ELF_BASE + DATA + 0x30)),
    "second of a pair": (ArmCode().raw(DATA_X8, "020d43a9").call().raw(RET), "x3", ("load", ELF_BASE + DATA + 0x38)),
    "slot and step": (ArmCode().raw(DATA_X8, "018540f8").call().raw(RET), "x1", ("load", ELF_BASE + DATA)),
    "register after the step": (ArmCode().raw(DATA_X8, "018540f8").call().raw(RET), "x8", None),
    "half of a slot": (ArmCode().raw(DATA_X8, "012940b9").call().raw(RET), "x1", None),
    "number": (ArmCode().raw("82038052").call().raw(RET), "x2", ("num", 28)),
    "number in two parts": (ArmCode().raw("62008052", "0220a072").call().raw(RET), "x2", ("num", 0x1000003)),
    "zero": (ArmCode().raw("e3031faa").call().raw(RET), "x3", ("num", 0)),
    "number over another register": (ArmCode().raw("e5008052", "e403052a").call().raw(RET), "x4", ("num", 7)),
    # Ghidra puts these programs so low that the half is the whole address.
    "half of a low address": (ArmCode().raw(DATA_X1, "e103012a").call().raw(RET), "x1", ("num", ELF_BASE + DATA)),
    "kept over a call": (ArmCode().raw(*SAVE, DATA_X8, "011540f9", "f30301aa").other_call().raw("e10313aa").call()
                         .raw(*RESTORE, RET), "x1", SLOT),
    "lost in a call": (ArmCode().raw(DATA_X8, "011540f9").other_call().call().raw(RET), "x1", None),
    "result of a call": (ArmCode().other_call().raw("f30300aa", "e10313aa").call().raw(RET), "x1", ("call", ELF_BASE + TEXT)),
    "stack": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "e10300f9").call().raw(LEAVE, RET), 0, SLOT),
    "first of a pair on the stack": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "e10f00a9").call().raw(LEAVE, RET), 0, SLOT),
    "second of a pair on the stack": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "ff0700a9").call().raw(LEAVE, RET), 8, SLOT),
    "zero of a pair on the stack": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "ff0700a9").call().raw(LEAVE, RET), 0, ("num", 0)),
    "number on the stack": (ArmCode().raw(ENTER, "e5008052", "e50300b9").call().raw(LEAVE, RET), 0, ("num", 7)),
    # Apple puts two numbers of 4 bytes next to each other.
    "packed numbers on the stack": (ArmCode().raw(ENTER, "e5008052", "82038052", "e50b0029").call().raw(LEAVE, RET), 4,
                                    ("num", 28)),
    "half of a slot on the stack": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "e10300b9").call().raw(LEAVE, RET), 0, None),
    "covered by a larger write": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "e10700f9", "e00300ad").call().raw(LEAVE, RET), 8,
                                  None),
    "stack through a register": (ArmCode().raw(ENTER, DATA_X8, "011540f9", "ea230091", "410100f9").call().raw(LEAVE, RET), 8,
                                 SLOT),
    # mov x29, sp; sub sp, sp, x5; mov sp, x29: a part of the stack with an unknown size, and back
    "stack after an unknown size": (ArmCode().raw(*SAVE, "fd030091", DATA_X8, "011540f9", "e10300f9", "ff6325cb", "bf030091")
                                    .call().raw(*RESTORE, RET), 0, SLOT),
    "unknown place on the stack": (ArmCode().raw(*SAVE, "fd030091", DATA_X8, "011540f9", "ff6325cb", "e10300f9").call()
                                   .raw("bf030091", *RESTORE, RET), 0, None),
    "stored and loaded again": (ArmCode().raw(*SAVE, "fd030091", DATA_X8, "011540f9", "a10f00f9").other_call()
                                .raw("a10f40f9").call().raw(*RESTORE, RET), "x1", SLOT),
    # cbz w5, over; both ways give the same value
    "two ways, one value": (ArmCode().raw(DATA_X8, "011540f9", "45000034", "011540f9").call().raw(RET), "x1", SLOT),
    "two ways, two values": (ArmCode().raw(DATA_X8, "011540f9", "45000034", "010140f9").call().raw(RET), "x1", None),
    "conditional": (ArmCode().raw(DATA_X8, "011540f9", "2100839a").call().raw(RET), "x1", None),
    "shifted": (ArmCode().raw(DATA_X1, "21f07dd3").call().raw(RET), "x1", None),
    "all arguments after the sixth": (ArmCode().raw(ENTER).other_call().raw("060080d2", "47008052", "ff0300b9", "ff0b00b9").call()
                                      .raw(LEAVE, RET), "stored", {"x6": "qword", "x7": "dword", 0: "dword", 8: "dword"}),
    "one argument after the sixth": (ArmCode().other_call().raw("26008052").call().raw(RET), "stored", {"x6": "dword"}),
    "no call before": (ArmCode().raw("26008052").call().raw(RET), "stored", None),
    "sum of two registers": (ArmCode().raw(DATA_X1, "2100038b").call().raw(RET), "x1", None),
    "argument of the function": (ArmCode().call().raw(RET), "x0", None),
}


def elf(code, machine):
    return make_elf(text=code.bytes.ljust(CALLEE, FILLER[machine]) + RET_BYTES[machine], machine=machine,
                    writable=bytes(0x200))


FILLER, RET_BYTES = {62: b"\xcc", ARM64: b"\0"}, {62: b"\xc3".ljust(16, b"\xcc"), ARM64: bytes.fromhex(RET)}
# macOS gives a number on the stack only 4 bytes, so one instruction can write two zeros.
TWO_ZEROS = ArmCode().raw(ENTER).other_call().raw("060080d2", "27008052", "ff0300f9").call().raw(LEAVE, RET)
MACOS = {
    "all arguments after the sixth": (TWO_ZEROS, "stored", {"x6": "qword", "x7": "dword", 0: "dword", 4: "dword"}),
    "second zero": (TWO_ZEROS, 4, ("num", 0)),
    "half of a pointer": (ArmCode().raw(ENTER, DATA_X1, "e10300f9").call().raw(LEAVE, RET), 4, None),
    "a pointer on the stack": (ArmCode().raw(ENTER).other_call().raw("e10300f9").call().raw(LEAVE, RET), "stored", {0: "qword"}),
}

GROUPS = {"windows": CASES, "system v": SYSTEM_V, "arm": ARM, "macos": MACOS}
KINDS = {"windows": "PE", "macos": "Mach-O"}


@pytest.fixture(scope="module")
def results():
    """All pieces in one Ghidra session, one program each, without the slow full analysis."""
    from ghidra_env import analyzed, start
    start()
    from nuitka_labels.flow import make_flow
    found = {}
    rdata = bytes(8) + struct.pack("<Q", BASE + DATA) + bytes(48)
    with tempfile.TemporaryDirectory() as folder:
        for group, cases in GROUPS.items():
            for number, (name, (code, place, _)) in enumerate(cases.items()):
                path = Path(folder) / f"{group[0]}{number}.exe"
                if group == "windows":
                    path.write_bytes(make_pe(text=code.bytes.ljust(CALLEE, b"\xcc") + b"\xc3".ljust(16, b"\xcc"),
                                             rdata=rdata, writable=bytes(0x200)))
                else:
                    path.write_bytes(elf(code, 62 if group == "system v" else ARM64))
                with analyzed(path, folder, f"{group[0]}{number}") as (_, program):
                    call = program.getListing().getInstructionAt(program.getImageBase().add(code.at))
                    assert call is not None and call.getFlowType().isCall(), name
                    flow = make_flow(program, KINDS.get(group, "ELF"))
                    found[group, name] = flow.stored(call) if place == "stored" else flow.argument(call, place)
    return found


@pytest.mark.parametrize("group, name", [(group, name) for group, cases in GROUPS.items() for name in cases])
def test_value_before_a_call(results, group, name):
    assert results[group, name] == GROUPS[group][name][2]
