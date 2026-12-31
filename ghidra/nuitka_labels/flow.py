"""What a register or a stack slot holds before an instruction.

Goes backwards over every way that leads to the instruction. There is an answer only if all
ways agree, so an answer is certain as far as Ghidra knows the ways. A value is one of

    ("num", n)      a number or an address
    ("load", a)     what the memory at address a holds
    ("call", a)     what the call at address a returned
    ("sp", n)       the stack pointer at the start of the function plus n
"""

import re

import jpype
from ghidra.app.cmd.function import CallDepthChangeInfo
from ghidra.program.util import ContextEvaluatorAdapter, SymbolicPropogator
from ghidra.util.task import TaskMonitor

_NEAR, _FAR = 300, 60_000  # steps
_DEPTH = 8
_MASK = 2**64 - 1
_PRESERVED = {"RBX", "RBP", "RDI", "RSI", "R12", "R13", "R14", "R15"}  # by calls on Windows x64
_BASES = {"R11", "RAX", "RBP"}  # may point to the stack
_OPERAND = re.compile(r"^(?:(\w+) ptr )?\[(?:(R\w+)(?: \+ (-?0x[0-9a-f]+))?|(0x[0-9a-f]+))\]$")
_NUMBER = re.compile(r"^-?0x[0-9a-f]+$")
# These change nothing but their first operand, the flags and, for some, the stack pointer.
_SIMPLE = {"MOV", "LEA", "XOR", "ADD", "SUB", "AND", "OR", "NOT", "NEG", "INC", "DEC", "MOVZX", "MOVSX", "MOVSXD", "SHL",
           "SHR", "SAR", "POP"}
_NOTHING = {"CMP", "TEST", "NOP", "PUSH", "RET", "JMP", "INT3"}


def _registers():
    names = {}
    for old in ("AX", "BX", "CX", "DX"):
        names |= {"R" + old: "R" + old, "E" + old: "R" + old, old: "R" + old, old[0] + "L": "R" + old, old[0] + "H": "R" + old}
    for old in ("SI", "DI", "BP", "SP"):
        names |= {"R" + old: "R" + old, "E" + old: "R" + old, old: "R" + old, old + "L": "R" + old}
    for number in range(8, 16):
        names |= {f"R{number}{end}": f"R{number}" for end in ("", "D", "W", "B")}
    return names


_WHOLE = _registers()


class _Step:
    """One instruction in a form that needs no more calls to Ghidra."""

    __slots__ = ("address", "mnemonic", "target", "source", "writes", "is_call")

    def __init__(self, instruction):
        self.address = instruction.getAddress()
        self.mnemonic, _, operands = str(instruction).partition(" ")
        self.is_call = bool(instruction.getFlowType().isCall())
        self.target, _, self.source = operands.partition(",")
        if self.is_call or self.mnemonic in _NOTHING or self.mnemonic[0] == "J":
            self.writes = frozenset()
        elif self.mnemonic in _SIMPLE:
            self.writes = frozenset({_WHOLE.get(self.target)})
        else:
            self.writes = frozenset(_WHOLE.get(str(item)) or _WHOLE.get(str(item.getBaseRegister()))
                                    for item in instruction.getResultObjects() if hasattr(item, "getBaseRegister"))


class Flow:
    def __init__(self, program):
        self.program = program
        self.listing, self.memory = program.getListing(), program.getMemory()
        self.references, self.functions = program.getReferenceManager(), program.getFunctionManager()
        self.space = program.getAddressFactory().getDefaultAddressSpace()
        self._unrecognized = {}  # start -> code, for functions that Ghidra does not have
        self._steps, self._ways, self._depths = {}, {}, {}
        self._known, self._running, self._writers = {}, set(), {}

    def argument(self, call, place):
        """A register name, or the offset of a stack argument from the stack pointer at the call."""
        if isinstance(place, int):
            depth = self._depth(call.getAddress())
            return None if depth is None else self.before(call, depth + place)
        return self.before(call, place)

    def address(self, value):
        """The Ghidra address for a number, None if it is none."""
        try:
            return self.space.getAddress(value)
        except (jpype.JException, OverflowError):  # 2**63 and more does not even fit into Java's long
            return None

    def add_function(self, start, body):
        """Treat code as a function, without changing the program."""
        self._unrecognized[start] = body
        self._ways.clear()
        self._known.clear()

    def start(self, address):
        """The start of the function around an address, None if there is no function."""
        function = self.functions.getFunctionContaining(address)
        if function is not None:
            return function.getEntryPoint()
        return next((start for start, body in self._unrecognized.items() if body.contains(address)), None)

    def body(self, start):
        function = self.functions.getFunctionAt(start)
        return self._unrecognized[start] if function is None else function.getBody()

    def before(self, instruction, place):
        """The value of a register (name) or a stack slot (offset from the function's start)."""
        key = instruction.getAddress().getOffset(), place
        if key in self._known:
            return self._known[key]
        if key in self._running or len(self._running) >= _DEPTH:
            return None
        self._running.add(key)
        try:
            value, complete = self._search(instruction, place, _NEAR)
            if not complete:
                value, complete = self._only_value(instruction, place)
            if not complete:
                value, _ = self._search(instruction, place, _FAR)
        finally:
            self._running.discard(key)
        self._known[key] = value
        return value

    def stored(self, call):
        """Offset of a stack argument -> "dword", "qword" or another size that is written since the call before.

        A function may change its stack arguments, so a caller writes all of them again for every call.
        None if several ways lead to the call.
        """
        depth, found, at = self._depth(call.getAddress()), {}, call
        for _ in range(_NEAR):
            ways = self._ways_to(at)
            if depth is None or ways is None or len(ways) != 1:
                return None
            at = ways[0]
            step = self._step(at)
            if step.is_call:
                return found
            match = _OPERAND.match(step.target)
            if step.mnemonic not in _NOTHING and match and (match[2] == "RSP" or match[2] in _BASES):
                place = self._memory_operand(at, step.target)
                if place and place[0] == "sp":
                    found.setdefault(place[1] - depth, match[1])
        return None

    # One instruction

    def _step(self, instruction):
        key = instruction.getAddress().getOffset()
        if key not in self._steps:
            self._steps[key] = _Step(instruction)
        return self._steps[key]

    def _depth(self, address):
        """The stack pointer before an instruction, counted from the start of its function."""
        start = self.start(address)
        if start is None:
            return None
        if start not in self._depths:
            function = self.functions.getFunctionAt(start)
            self._depths[start] = (CallDepthChangeInfo(function, True).getSPDepth if function
                                   else self._follow_stack(start))
        depth = self._depths[start](address)
        return None if depth is None or abs(int(depth)) >= 2**24 else int(depth)

    def _follow_stack(self, start):
        """What CallDepthChangeInfo does, which only takes a function that Ghidra has."""
        stack = self.program.getCompilerSpec().getStackPointer()
        follower = SymbolicPropogator(self.program, True)
        follower.setParamRefCheck(False)
        follower.setReturnRefCheck(False)
        follower.setStoredRefCheck(False)
        follower.setRegister(start, stack)
        follower.flowConstants(start, self.body(start), ContextEvaluatorAdapter(), True, TaskMonitor.DUMMY)

        def depth(address):
            value = follower.getRegisterValue(address, stack)
            relative = value and value.getRelativeRegister()
            return None if value is None or relative and not relative.equals(stack) else value.getValue()
        return depth

    def _ways_to(self, instruction):
        """The instructions that can run right before this one, None if that is unknown."""
        address = instruction.getAddress()
        key = address.getOffset()
        if key not in self._ways:
            self._ways[key] = self._find_ways(address)
        return self._ways[key]

    def _find_ways(self, address):
        if self.functions.getFunctionAt(address) or address in self._unrecognized:
            return None
        found = {}
        for reference in self.references.getReferencesTo(address):
            kind = reference.getReferenceType()
            if kind.isCall():
                return None
            if kind.isFlow():
                found[reference.getFromAddress()] = None
        before = self.listing.getInstructionBefore(address)
        if before is not None and before.getFallThrough() == address:
            found[before.getAddress()] = None
        ways = [self.listing.getInstructionAt(place) for place in found]
        return ways if ways and all(ways) else None

    def _memory_operand(self, instruction, text):
        """The place of a memory operand as ("num", address), ("sp", offset) or None."""
        match = _OPERAND.match(text)
        if not match:
            return None
        _, base, offset, absolute = match.groups()
        if absolute:
            return "num", int(absolute, 16)
        value = self._register(instruction, base)
        return self._add(value, int(offset, 16) if offset else 0)

    def _register(self, instruction, name):
        if name == "RSP":
            depth = self._depth(instruction.getAddress())
            return None if depth is None else ("sp", depth)
        return self.before(instruction, name)

    @staticmethod
    def _add(value, number):
        if value is None or value[0] not in ("num", "sp"):
            return None
        return value[0], value[1] + number & _MASK if value[0] == "num" else value[1] + number

    def _read(self, instruction, text):
        """The value of a source operand: ("place", p) means the same as place p before."""
        if text in _WHOLE:
            if text == "RSP":
                return self._register(instruction, text)
            return ("place", text) if _WHOLE[text] == text else None
        if _NUMBER.match(text):
            return "num", int(text, 16) & _MASK
        if not text.startswith("qword ptr "):
            return None
        place = self._memory_operand(instruction, text)
        if place is None:
            return None
        if place[0] == "sp":
            return "place", place[1]
        return self._constant_pointer(place[1]) or ("load", place[1])

    def _half(self, instruction, text):
        """The value of a 32 bit source operand. Only small numbers are worth anything there."""
        if _NUMBER.match(text):
            value = "num", int(text, 16) & _MASK
        elif text in _WHOLE and (text[0] == "E" or text[-1] == "D"):
            value = self.before(instruction, _WHOLE[text])
        else:
            return None
        return value if value and value[0] == "num" and value[1] < 2**31 else None

    def _constant_pointer(self, offset):
        """A pointer in read-only memory. GCC uses them (".refptr"); it cannot change."""
        address = self.address(offset)
        block = self.memory.getBlock(address) if address else None
        if block is None or block.isWrite() or not block.isInitialized():
            return None
        try:
            return "num", self.memory.getLong(address) & _MASK
        except jpype.JException:  # not completely in memory
            return None

    def _effect(self, instruction, place):
        """What the instruction does to a place: a value, None for unknown, ("place", p) to go on."""
        step = self._step(instruction)
        same = "place", place
        if step.is_call:
            if place == "RAX":
                return "call", step.address.getOffset()
            return same if isinstance(place, int) or place in _PRESERVED else None
        if isinstance(place, int):
            match = _OPERAND.match(step.target)
            if step.mnemonic != "MOV" or not match or match[2] != "RSP" and match[2] not in _BASES:
                return same
            target = self._memory_operand(instruction, step.target)
            if target != ("sp", place):
                return same
            if match[1] == "dword":
                return self._half(instruction, step.source)
            return self._read(instruction, step.source) if match[1] == "qword" else None
        if place not in step.writes:
            return same
        if step.target not in _WHOLE or _WHOLE[step.target] != place:
            return None
        if step.mnemonic == "XOR" and step.source == step.target:
            return "num", 0
        whole = step.target == place
        if step.mnemonic == "MOV":
            if whole:
                return self._read(instruction, step.source)
            return self._half(instruction, step.source) if step.target[0] == "E" or step.target[-1] == "D" else None
        if whole and step.mnemonic == "LEA":
            if _NUMBER.match(step.source):  # [rip + x], already added up
                return "num", int(step.source, 16)
            return self._memory_operand(instruction, step.source)
        if whole and step.mnemonic in ("ADD", "SUB") and _NUMBER.match(step.source):
            number = int(step.source, 16)
            return self._add(self.before(instruction, place), number if step.mnemonic == "ADD" else -number)
        return None

    # Many instructions

    def _search(self, instruction, place, limit):
        """(value, whether everything was seen)"""
        waiting, seen, values = [(instruction, place)], set(), set()
        while waiting:
            at, wanted = waiting.pop()
            ways = self._ways_to(at)
            if ways is None:
                return None, not isinstance(wanted, str) or wanted not in _PRESERVED
            for way in ways:
                key = way.getAddress().getOffset(), wanted
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > limit:
                    return None, False
                value = self._effect(way, wanted)
                if value is None:
                    return None, True
                if value[0] == "place":
                    waiting.append((way, value[1]))
                    continue
                values.add(value)
                if len(values) > 1:
                    return None, True
        return (values.pop() if values else None), True

    def _only_value(self, instruction, place):
        """The one value that the function ever gives to a register that calls preserve."""
        start = self.start(instruction.getAddress())
        if start is None or place not in _PRESERVED:
            return None, False
        if start not in self._writers:
            writers = self._writers[start] = {}
            for item in self.listing.getInstructions(self.body(start), True):
                for name in self._step(item).writes & _PRESERVED:
                    if not self._leaves(item):
                        writers.setdefault(name, []).append(item)
        writers = self._writers[start].get(place, [])
        if len(writers) != 1:
            return None, False
        value = self._effect(writers[0], place)
        if value and value[0] == "place":
            value = self.before(writers[0], value[1])
        return value, value is not None

    def _leaves(self, instruction):
        """Whether the function ends right after this, so it only restores the register."""
        for _ in range(_NEAR):
            if instruction is None or instruction.getFlowType().isCall():
                return False
            if instruction.getFlowType().isTerminal():
                return True
            following = instruction.getFallThrough()
            instruction = self.listing.getInstructionAt(following) if following else None
        return False
