"""The value of registers and stack slots before a call, on small pieces of machine code."""

import os
import struct
import tempfile
from pathlib import Path

import pytest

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


@pytest.fixture(scope="module")
def results():
    """All pieces in one Ghidra session, one program each, without the slow full analysis."""
    from ghidra_env import analyzed, start
    start()
    from nuitka_labels.flow import Flow
    found = {}
    rdata = bytes(8) + struct.pack("<Q", BASE + DATA) + bytes(48)
    with tempfile.TemporaryDirectory() as folder:
        for number, (name, (code, place, _)) in enumerate(CASES.items()):
            path = Path(folder) / f"{number}.exe"
            path.write_bytes(make_pe(text=code.bytes.ljust(CALLEE, b"\xcc") + b"\xc3".ljust(16, b"\xcc"),
                                     rdata=rdata, writable=bytes(0x200)))
            with analyzed(path, folder, f"p{number}") as (_, program):
                call = program.getListing().getInstructionAt(program.getImageBase().add(code.at))
                assert call is not None and call.getFlowType().isCall(), name
                found[name] = Flow(program).argument(call, place)
    return found


@pytest.mark.parametrize("name", CASES)
def test_value_before_a_call(results, name):
    assert results[name] == CASES[name][2]
