"""What a register or a stack slot holds before an instruction.

Goes backwards over every way that leads to the instruction. There is an answer only if all
ways agree, so an answer is certain as far as Ghidra knows the ways. A value is one of

    ("num", n)      a number or an address
    ("load", a)     what the memory at address a holds
    ("call", a)     what the call at address a returned
    ("sp", n)       the stack pointer at the start of the function plus n
"""

import re
from bisect import bisect_right
from operator import itemgetter

import jpype

_NEAR, _FAR = 300, 60_000  # steps
_FIRST = itemgetter(0)
_OBJECT = 80  # instructions that fill an object, in each direction
_DEPTH = 8
_MASK = 2**64 - 1
_SAVED = {"RBX", "RBP", "R12", "R13", "R14", "R15"}  # calls do not change them on any system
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


def make_flow(program, kind):
    """The right one for a program. `kind` is the format of its file."""
    if str(program.getLanguage().getProcessor()) == "AARCH64":
        from .flow_arm import ArmFlow
        return ArmFlow(program, kind)
    return X86Flow(program, kind)


class Flow:
    """What does not depend on the processor."""

    step = None  # makes an instruction easy to use
    result = ""  # the register with the result of a call
    preserved = frozenset()  # registers that a call does not change
    places = ()  # of the arguments: registers, then offsets from the stack pointer at the call
    writes_all = False  # whether a call gets all arguments if `stored` cannot tell which ones

    def __init__(self, program):
        self.program = program
        self.listing, self.memory = program.getListing(), program.getMemory()
        self.references, self.functions = program.getReferenceManager(), program.getFunctionManager()
        self.space = program.getAddressFactory().getDefaultAddressSpace()
        self._unrecognized = {}  # start -> code, for functions that Ghidra does not have
        self._ranges = []  # the same as (first, last, start), in the order of the addresses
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

    def add_functions(self, bodies):
        """Treat code as functions (start -> code), without changing the program."""
        self._unrecognized.update(bodies)
        for start in bodies:
            self._ways.pop(start.getOffset(), None)
        new = [(part.getMinAddress().getOffset(), part.getMaxAddress().getOffset(), start)
               for start, body in bodies.items() for part in body]
        new.sort(key=_FIRST)
        self._ranges += new
        self._ranges.sort(key=_FIRST)

        def is_new(offset):
            at = bisect_right(new, offset, key=_FIRST) - 1
            return at >= 0 and offset <= new[at][1]
        # Only code that belongs to a function now can have another value, and what was not known before.
        self._known = {key: value for key, value in self._known.items() if value is not None and not is_new(key[0])}

    def has_function(self, start):
        return start in self._unrecognized or self.functions.getFunctionAt(start) is not None

    def start(self, address):
        """The start of the function around an address, None if there is no function."""
        function = self.functions.getFunctionContaining(address)
        if function is not None:
            return function.getEntryPoint()
        offset = address.getOffset()
        at = bisect_right(self._ranges, offset, key=_FIRST) - 1
        return self._ranges[at][2] if at >= 0 and offset <= self._ranges[at][1] else None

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

    # One instruction

    def _step(self, instruction):
        key = instruction.getAddress().getOffset()
        if key not in self._steps:
            self._steps[key] = self.step(instruction)
        return self._steps[key]

    def _depth(self, address):
        """The stack pointer before an instruction, counted from the start of its function."""
        return self._stack(address)[0]

    def _stack(self, address):
        """(stack pointer, frame pointer) before an instruction. None for one that is not known or no frame pointer."""
        start = self.start(address)
        if start is None:
            return None, None
        if start not in self._depths:
            self._depths[start] = self._follow_stack(start)
        return self._depths[start].get(address.getOffset(), (None, None))

    def _follow_stack(self, start):
        """Address -> (stack pointer, frame pointer) before it, counted from the start, or None.

        Ghidra's own classes for this need half a minute for a large function. Few instructions change the stack pointer.
        """
        depths, waiting = {}, [(start, 0, None)]
        while waiting:
            address, depth, frame = waiting.pop()
            while address is not None:
                offset = address.getOffset()
                before = depths.get(offset, (depth, frame))
                state = depth if before[0] == depth else None, frame if before[1] == frame else None
                if offset in depths and state == before:
                    break
                depths[offset] = depth, frame = state
                instruction = self.listing.getInstructionAt(address)
                if instruction is None:
                    break
                step = self._step(instruction)
                if not step.is_call:
                    depth, frame = self._stack_after(step, depth, frame)
                    waiting += [(target, depth, frame) for target in instruction.getFlows() if self.start(target) == start]
                address = instruction.getFallThrough()
        return depths

    def _stack_after(self, step, depth, frame):
        """The stack pointer and the frame pointer after an instruction, counted from the start of the function, or None."""
        raise NotImplementedError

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

    @staticmethod
    def _add(value, number):
        if value is None or value[0] not in ("num", "sp"):
            return None
        return value[0], value[1] + number & _MASK if value[0] == "num" else value[1] + number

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
        raise NotImplementedError

    def stored(self, call):
        """Place of an argument after the sixth -> "dword", "qword" or another size that is written since the call before.

        A function may change its arguments, so a caller writes all of them again for every call.
        None if several ways lead to the call.
        """
        depth, found, at = self._depth(call.getAddress()), {}, call
        for _ in range(_NEAR):
            ways = self._ways_to(at)
            if depth is None or ways is None or len(ways) != 1:
                return None
            at = ways[0]
            if self._step(at).is_call:
                return found
            for place, size in self._written(at, self._step(at)):
                found.setdefault(place if isinstance(place, str) else place - depth, size)
        return None

    def _written(self, instruction, step):
        """(place, size) of what an instruction writes, if it can be an argument after the sixth."""
        raise NotImplementedError

    def fields(self, instruction):
        """(register with the address of an object, offset, register that is written there) for whole registers."""
        raise NotImplementedError

    def object_fields(self, start, value):
        """(offset of `value`, {offset: value of every field}) of an object that gets `value`.

        `start` is the instruction that takes the address `value`. Only the code around it is read in which no
        other function is called and the register with the object stays the same. None if there is no such object.
        """
        for store in self._straight(start, True):
            for base, offset, register in self.fields(store):
                if self.before(store, register) != ("num", value) or (self.before(store, base) or " ")[0] == "sp":
                    continue
                found = {}
                for forward in (False, True):
                    for at in self._straight(store, forward):
                        if at != store or forward:
                            found |= {place: self.before(at, item) for other, place, item in self.fields(at) if other == base}
                        step = self._step(at)
                        if at != store and (step.is_call or base in step.writes):
                            break
                return offset, found
        return None

    def _straight(self, instruction, forward):
        """An instruction and those after or before it that run one after the other if nothing jumps."""
        for _ in range(_OBJECT):
            yield instruction
            if forward:
                following = instruction.getFallThrough()
                instruction = self.listing.getInstructionAt(following) if following else None
            else:
                previous = self.listing.getInstructionBefore(instruction.getAddress())
                instruction = previous if previous and previous.getFallThrough() == instruction.getAddress() else None
            if instruction is None:
                return

    # Many instructions

    def _search(self, instruction, place, limit):
        """(value, whether everything was seen)"""
        waiting, seen, values = [(instruction, place)], set(), set()
        while waiting:
            at, wanted = waiting.pop()
            ways = self._ways_to(at)
            if ways is None:
                return None, not isinstance(wanted, str) or wanted not in self.preserved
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
                    # Code that is read from top to bottom asks for the same registers again and again.
                    known = self._known.get((key[0], value[1]))
                    if known is None:
                        waiting.append((way, value[1]))
                        continue
                    value = known
                values.add(value)
                if len(values) > 1:
                    return None, True
        return (values.pop() if values else None), True

    def _only_value(self, instruction, place):
        """The one value that the function ever gives to a register that calls preserve."""
        start = self.start(instruction.getAddress())
        if start is None or place not in self.preserved:
            return None, False
        if start not in self._writers:
            writers = self._writers[start] = {}
            for item in self.listing.getInstructions(self.body(start), True):
                for name in self._step(item).writes & self.preserved:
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


class X86Flow(Flow):
    step = _Step
    result = "RAX"

    def __init__(self, program, kind):
        super().__init__(program)
        if kind == "PE":
            self.preserved = _SAVED | {"RDI", "RSI"}
            self.places = ("RCX", "RDX", "R8", "R9", 0x20, 0x28, 0x30, 0x38, 0x40, 0x48)
            self.writes_all = True
            self.bases = {"RSP", "RBP", "RAX", "R11"}  # may point to the stack
        else:
            self.preserved = _SAVED
            self.places = ("RDI", "RSI", "RDX", "RCX", "R8", "R9", 0, 8, 0x10, 0x18)
            self.bases = {"RSP", "RBP"}

    def written_by(self, store, address):
        """The register that an instruction writes to an address, None if it is not clear."""
        source = store.getRegister(1) if store.getNumOperands() == 2 else None
        return str(source.getName()) if source else None

    def _written(self, instruction, step):
        if step.mnemonic == "PUSH":
            depth = self._depth(step.address)
            if depth is not None:
                yield depth - 8, "push"
            return
        match = _OPERAND.match(step.target)
        if step.mnemonic not in _NOTHING and match and match[2] in self.bases:
            place = self._memory_operand(instruction, step.target)
            if place and place[0] == "sp":
                yield place[1], match[1]

    def _stack_after(self, step, depth, frame):
        def value():
            if step.mnemonic in ("ADD", "SUB") and step.target == "RSP" and depth is not None and _NUMBER.match(step.source):
                return depth + int(step.source, 16) * (1 if step.mnemonic == "ADD" else -1)
            match = _OPERAND.match(step.source if step.mnemonic == "LEA" else f"[{step.source}]")
            base = {"RSP": depth, "RBP": frame}.get(match[2]) if match and step.mnemonic in ("MOV", "LEA") else None
            return None if base is None else base + int(match[3] or "0", 16)
        if step.mnemonic == "PUSH":
            return None if depth is None else depth - 8, frame
        if step.mnemonic == "LEAVE":
            return None if frame is None else frame + 8, None
        if step.mnemonic == "POP":
            return None if depth is None or step.target == "RSP" else depth + 8, None if step.target == "RBP" else frame
        return value() if "RSP" in step.writes else depth, value() if "RBP" in step.writes else frame

    def fields(self, instruction):
        step = self._step(instruction)
        match = _OPERAND.match(step.target) if step.mnemonic == "MOV" else None
        if match and match[1] == "qword" and match[2] not in (None, "RSP") and _WHOLE.get(step.source) == step.source:
            yield match[2], int(match[3] or "0", 16), step.source

    # One instruction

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
        if name == "RBP" and (frame := self._stack(instruction.getAddress())[1]) is not None:
            return "sp", frame
        return self.before(instruction, name)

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

    def _effect(self, instruction, place):
        """What the instruction does to a place: a value, None for unknown, ("place", p) to go on."""
        step = self._step(instruction)
        same = "place", place
        if step.is_call:
            if place == self.result:
                return "call", step.address.getOffset()
            return same if isinstance(place, int) or place in self.preserved else None
        if isinstance(place, int):
            if step.mnemonic == "PUSH":
                depth = self._depth(step.address)
                return self._read(instruction, step.target) if depth is not None and depth - 8 == place else same
            match = _OPERAND.match(step.target)
            if step.mnemonic != "MOV" or not match or match[2] not in self.bases or (
                    match[2] == "RBP" and self._stack(step.address)[1] is None):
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
