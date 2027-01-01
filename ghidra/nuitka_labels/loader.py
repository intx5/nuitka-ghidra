"""Find the calls that load the constants of each module."""

from collections import defaultdict

import jpype

from nuitka_constants.analysis import find_names, is_program

from .flow import make_flow

_MAX_NAME = 4096
_MAX_STEPS = 64


def original_file(program, limit):
    """The bytes of the imported file, as Ghidra keeps them. None if they are too many."""
    for stored in program.getMemory().getAllFileBytes():
        if stored.getSize() < 4 or not is_program(bytes(stored.getOriginalByte(at) & 0xFF for at in range(4))):
            continue
        if stored.getSize() > limit:
            return None
        buffer = jpype.JArray(jpype.JByte)(int(stored.getSize()))
        stored.getOriginalBytes(0, buffer)
        return memoryview(buffer).tobytes()
    return b""


def raw_name(block):
    return bytes.fromhex(block["name_utf8_hex"]) if "name_utf8_hex" in block else block["name"].encode("utf-8")


class Loader:
    """The function that all modules call with the address of their table and their name."""

    def __init__(self, program, data, result, monitor):
        self.program, self.data, self.result, self.monitor = program, data, result, monitor
        self.memory, self.listing = program.getMemory(), program.getListing()
        self.references = program.getReferenceManager()
        self.flow = make_flow(program, result["file"]["format"])
        _, self.table_place, self.name_place, *_ = self.flow.places
        self.loader, self.problem = None, ""
        self.tables = defaultdict(set)  # raw name -> table addresses, None if unknown
        self.calls = defaultdict(list)  # raw name -> call instructions
        self.strings = defaultdict(list)  # raw name -> addresses of its text
        self.unnamed = []  # calls whose name could not be read

    def find(self):
        names = {raw_name(block) for block in self.result["blocks"]} - {b""}
        reached = defaultdict(set)  # function address -> names passed to it
        for name, text in self._strings(names):
            self.strings[name].append(text)
            for reference in self.references.getReferencesTo(text):
                call = self.call_after(reference.getFromAddress())
                if call and self._value(call, self.name_place) == text:
                    reached[self.target(call)].add(name)
        if not reached:
            self.problem = "no call passes a module name. The loader was not found; was the program analyzed?"
            return False
        best = max(reached, key=lambda target: len(reached[target]))
        rivals = [target for target in reached if target != best and len(reached[target]) == len(reached[best])]
        missed = set().union(*reached.values()) - reached[best]
        if rivals or missed or len(reached[best]) < min(2, len(names)):
            self.problem = "module names are passed to more than one function, so the loader is not certain."
            return False
        self.loader = best
        for reference in self.references.getReferencesTo(best):
            self.monitor.checkCancelled()
            call = self.listing.getInstructionAt(reference.getFromAddress())
            if call and reference.getReferenceType().isFlow():
                self._read_call(call)
        return True

    def _read_call(self, call):
        text = self._value(call, self.name_place)
        name = self.string_at(text) if text else None
        if name is None:
            self.unnamed.append(call.getAddress())
        else:
            self.calls[name].append(call)
            self.tables[name].add(self._value(call, self.table_place))

    def _strings(self, names):
        """Addresses where one of the names is a complete C string, outside the blob."""
        start = self.result["blob"]["file_offset"]
        end = start + self.result["blob"]["size"]
        for name, offset in find_names(self.data, names, endings=self.result["file"]["format"] != "PE"):
            self.monitor.checkCancelled()
            if not start <= offset < end:
                for address in self.memory.locateAddressesForFileOffset(offset):
                    yield name, address

    def string_at(self, address):
        raw = bytearray()
        try:
            while len(raw) <= _MAX_NAME:
                byte = self.memory.getByte(address.add(len(raw))) & 0xFF
                if not byte:
                    return bytes(raw)
                raw.append(byte)
        except jpype.JException:  # not in memory
            pass
        return None

    def call_after(self, address):
        """The next direct call that always runs after the instruction at this address."""
        instruction = self.listing.getInstructionAt(address)
        for _ in range(_MAX_STEPS):
            if instruction is None:
                return None
            flow, target = instruction.getFlowType(), self.target(instruction)
            if target and (flow.isCall() or self.program.getFunctionManager().getFunctionAt(target)):
                return instruction
            following = target or instruction.getFallThrough()
            if flow.isCall() or flow.isConditional() or following is None:
                return None
            instruction = self.listing.getInstructionAt(following)
        return None

    @staticmethod
    def target(instruction):
        """Where a direct call or an unconditional jump goes."""
        flow = instruction.getFlowType()
        if not (flow.isCall() or flow.isJump() and flow.isUnConditional()) or flow.isComputed():
            return None
        flows = instruction.getFlows()
        return flows[0] if len(flows) == 1 else None

    def _value(self, call, register):
        """The address in a register at a call, None if it is not certain."""
        value = self.flow.argument(call, register)
        return self.flow.address(value[1]) if value and value[0] == "num" else None
