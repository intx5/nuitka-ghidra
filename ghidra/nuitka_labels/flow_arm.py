"""The value of registers and stack slots in ARM64 code, see flow.py."""

import re

from .flow import _MASK, Flow

_MEMORY = re.compile(r"^\[(x\d+|sp)(?:, #(-?0x[0-9a-f]+))?\](!?)$")
_NUMBER = re.compile(r"^#?(-?0x[0-9a-f]+)$")
_OPERANDS = re.compile(r"\[[^\]]*\]!?|[^\s,][^,]*")
_SHIFT = re.compile(r"^LSL #(0x[0-9a-f]+|[0-9]+)$")
_LOADS, _STORES = {"ldr", "ldur", "ldp", "ldnp"}, {"str", "stur", "stp", "stnp"}
_SIZES = {"x": 8, "w": 4, "b": 1, "h": 2, "s": 4, "d": 8, "q": 16}
# May point to the stack: the frame pointer and the registers for values that are needed for a moment.
_BASES = {"sp", "x29", *(f"x{number}" for number in range(8, 18))}
_WHOLE = {f"{kind}{number}": f"x{number}" for number in range(31) for kind in "xw"}
_ZERO = {"xzr", "wzr"}


class _Step:
    """One instruction in a form that needs no more calls to Ghidra."""

    __slots__ = ("address", "mnemonic", "operands", "writes", "is_call")

    def __init__(self, instruction):
        self.address = instruction.getAddress()
        self.mnemonic, _, operands = str(instruction).partition(" ")
        self.operands = _OPERANDS.findall(operands)
        self.is_call = bool(instruction.getFlowType().isCall())
        self.writes = frozenset() if self.is_call else frozenset(
            _WHOLE.get(str(item)) or _WHOLE.get(str(item.getBaseRegister()))
            for item in instruction.getResultObjects() if hasattr(item, "getBaseRegister"))


class ArmFlow(Flow):
    step = _Step
    result = "x0"
    preserved = frozenset(f"x{number}" for number in range(19, 30))

    def __init__(self, program, kind):
        super().__init__(program)
        # Apple gives every argument on the stack only the bytes it needs. There, these are numbers of 4 bytes.
        self.places = (*(f"x{number}" for number in range(8)), *((0, 4) if kind == "Mach-O" else (0, 8)))

    def written_by(self, store, address):
        """The register that an instruction writes to an address, None if it is not clear."""
        step = self._step(store)
        for register, size, place in self._accesses(store, step, _STORES):
            if size == 8 and place == ("num", address.getOffset()):
                return register
        return None

    def _written(self, instruction, step):
        for name in self.places[6:8]:
            if name in step.writes:
                yield name, "dword" if "w" + name[1:] in step.operands[:2] else "qword"
        for register, size, place in self._accesses(instruction, step, _STORES):
            if place and place[0] == "sp":
                if register == "xzr" and 4 in self.places:  # two numbers
                    yield place[1], "dword"
                    yield place[1] + 4, "dword"
                else:
                    yield place[1], {4: "dword", 8: "qword"}.get(size, "")

    def fields(self, instruction):
        step = self._step(instruction)
        if step.mnemonic in _STORES:
            count = 2 if step.mnemonic.endswith("p") else 1
            match = _MEMORY.match(step.operands[count]) if len(step.operands) == count + 1 else None
            if match and match[1] != "sp" and not match[3]:
                for number, register in enumerate(step.operands[:count]):
                    if register[0] == "x" and register not in _ZERO:
                        yield match[1], int(match[2] or "0", 16) + 8 * number, register

    def _stack_after(self, step, depth, frame):
        def sum_of(operands):
            base = {"sp": depth, "x29": frame}.get(operands[0]) if operands else None
            number = _NUMBER.match(operands[1]) if len(operands) > 1 else None
            shift = _SHIFT.match(operands[2]) if len(operands) > 2 else None
            if base is None or len(operands) > 1 and number is None or len(operands) > 2 and shift is None:
                return None
            amount = int(number[1], 16) << (int(shift[1], 0) if shift else 0) if number else 0
            return base - amount if step.mnemonic == "sub" else base + amount
        if step.operands and step.operands[0] in ("sp", "x29"):
            value = sum_of(step.operands[1:]) if step.mnemonic in ("mov", "add", "sub") else None
            return (value, frame) if step.operands[0] == "sp" else (depth, value)
        for number, operand in enumerate(step.operands):
            match = _MEMORY.match(operand)
            if match and match[1] == "sp":
                after = _NUMBER.match(step.operands[number + 1]) if len(step.operands) > number + 1 else None
                change = int(match[2] or "0", 16) if match[3] else int(after[1], 16) if after else 0
                depth = None if depth is None else depth + change
        return depth, None if "x29" in step.writes else frame

    # One instruction

    def _accesses(self, instruction, step, mnemonics):
        """(register, size, place) for every register that is loaded or stored."""
        if step.mnemonic not in mnemonics:
            return
        count = 2 if step.mnemonic.endswith("p") else 1
        registers, memory = step.operands[:count], step.operands[count:]
        match = _MEMORY.match(memory[0]) if memory else None
        # A number after the brackets is added to the register later, and "!" means that it is added before.
        near = _NUMBER.match(memory[0]) if memory else None  # an address close to the instruction
        place = (self._add(self._register(instruction, match[1]), int(match[2] or "0", 16)) if match
                 else ("num", int(near[1], 16)) if near else None)
        for number, register in enumerate(registers):
            size = 8 if register == "xzr" else 4 if register == "wzr" else _SIZES.get(register[0], 0)
            yield register, size, self._add(place, number * size)

    def _register(self, instruction, name):
        if name == "sp":
            depth = self._depth(instruction.getAddress())
            return None if depth is None else ("sp", depth)
        return self.before(instruction, name)

    def _read(self, instruction, text):
        """The value of a source operand: ("place", p) means the same as place p before."""
        if text in _ZERO:
            return "num", 0
        if text == "sp":
            return self._register(instruction, text)
        if text in _WHOLE:
            return ("place", text) if text[0] == "x" else self._half(instruction, text)
        match = _NUMBER.match(text)
        return ("num", int(match[1], 16) & _MASK) if match else None

    def _half(self, instruction, text):
        """The value of a 32 bit source operand. Only small numbers are worth anything there."""
        value = self._read(instruction, text) if text in _ZERO or text not in _WHOLE else self.before(instruction, _WHOLE[text])
        return value if value and value[0] == "num" and value[1] < 2**31 else None

    def _effect(self, instruction, place):
        step = self._step(instruction)
        same = "place", place
        if step.is_call:
            if place == self.result:
                return "call", step.address.getOffset()
            return same if isinstance(place, int) or place in self.preserved else None
        if isinstance(place, int):
            return self._effect_on_stack(instruction, step, place)
        if place not in step.writes:
            return same
        if step.mnemonic in _LOADS:
            for register, size, source in self._accesses(instruction, step, _LOADS):
                if register == place:
                    if source is None or size != 8:
                        return None
                    return ("place", source[1]) if source[0] == "sp" else self._constant_pointer(source[1]) or ("load", source[1])
            return None  # the other half of a register, or the register with the address was changed
        target, *sources = step.operands
        if _WHOLE.get(target) != place or not sources:
            return None
        wide = target[0] == "x"
        if step.mnemonic == "mov":
            return self._read(instruction, sources[0]) if wide else self._half(instruction, sources[0])
        if step.mnemonic in ("adr", "adrp") and wide:
            return self._read(instruction, sources[0])
        shift = _SHIFT.match(sources[-1])
        bits = int(shift[1], 0) if shift else 0
        number = _NUMBER.match(sources[-2 if shift and len(sources) > 1 else -1])
        if number is None:
            return None
        amount = int(number[1], 16) << bits
        if step.mnemonic == "movk":
            value = self.before(instruction, place)
            return ("num", value[1] & ~(0xFFFF << bits) | amount) if value and value[0] == "num" else None
        if step.mnemonic in ("add", "sub") and wide:
            return self._add(self._register(instruction, sources[0]), amount if step.mnemonic == "add" else -amount)
        return None

    def _effect_on_stack(self, instruction, step, place):
        match = next((found for text in step.operands if (found := _MEMORY.match(text))), None)
        if step.mnemonic not in _STORES or not match or match[1] not in _BASES:
            return "place", place
        for register, size, target in self._accesses(instruction, step, _STORES):
            if target is None or target[0] != "sp" or not target[1] <= place < target[1] + max(size, 1):
                continue
            if register in _ZERO:
                return "num", 0
            if target[1] != place or size not in (4, 8):
                return None
            return self._read(instruction, register) if size == 8 else self._half(instruction, register)
        return "place", place
