"""Find the constant tables of a Nuitka program in Ghidra and label their slots.

First a plan is made, and making it changes nothing. Writing happens afterwards in one
transaction. Whatever is in doubt is left alone and reported. No symbols are needed.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field

from ghidra.program.model.address import Address
from ghidra.program.model.lang import Register
from ghidra.program.model.listing import BookmarkType, CommentType, Program
from ghidra.program.model.scalar import Scalar
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import TaskMonitor

import jpype
from nuitka_constants import Limits, analyze

from .text import comment, labels, literal, namespaces

NAMESPACE = "nuitka"
CATEGORY = "Nuitka"
STATUS_OPTION = "Nuitka constants"
POINTER = 8
LIMITS = Limits()
_MAX_NAME = 4096
_MAX_STEPS = 64
_MAX_WARNINGS = 50
_PRESERVED = {"RBX", "RBP", "RDI", "RSI", "R12", "R13", "R14", "R15"}  # by calls on Windows x64


@dataclass
class Slot:
    address: object
    module: str
    namespace: str
    index: int
    label: str
    comment: str


@dataclass
class Skipped:
    module: str
    reason: str


@dataclass
class Report:
    status: str
    message: str
    structure: str = "NONE"
    integrity: str = "UNCHECKED"
    result: dict = None
    loader: object = None
    tables: dict = field(default_factory=dict)  # module -> address
    slots: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    warnings: list = field(default_factory=list)  # (address, text)
    labeled: int = 0
    commented: int = 0
    kept_labels: int = 0
    kept_comments: int = 0
    changed: bool = False

    def summary(self):
        lines = [f"{self.status}: {self.message}"]
        if self.result and self.result["blob"]:
            lines.append(f"structure {self.structure}, integrity {self.integrity}, "
                         f"layout {self.result['version']['layout']}")
        if self.loader:
            lines.append(f"loader {self.loader}, {len(self.tables)} tables, {len(self.slots)} slots")
        lines += [f"not labeled: {item.module or 'shared constants'}: {item.reason}" for item in self.skipped]
        lines += [f"problem: {text}" for text in self.problems]
        lines.append(f"{self.labeled} labels and {self.commented} comments written, "
                     f"{self.kept_labels} names and {self.kept_comments} comments of others kept")
        return "\n".join(lines)


def label_program(program, dry_run=False, monitor=TaskMonitor.DUMMY):
    report = make_plan(program, monitor)
    if not dry_run:
        write_plan(program, report, monitor)
    return report


# Planning


def original_file(program):
    """The bytes of the imported file, as Ghidra keeps them. None if they are too many."""
    for stored in program.getMemory().getAllFileBytes():
        if stored.getSize() < 2 or bytes(b & 0xFF for b in (stored.getOriginalByte(0), stored.getOriginalByte(1))) != b"MZ":
            continue
        if stored.getSize() > LIMITS.file_size:
            return None
        buffer = jpype.JArray(jpype.JByte)(int(stored.getSize()))
        stored.getOriginalBytes(0, buffer)
        return memoryview(buffer).tobytes()
    return b""


def c_strings(data, wanted):
    """(text, offset) of every wanted text that stands between zero bytes."""
    for match in re.finditer(rb"(?<![^\0])[^\0]+", data):
        if match.end() < len(data) and match.group() in wanted:
            yield match.group(), match.start()


def make_plan(program, monitor=TaskMonitor.DUMMY):
    data = original_file(program)
    if data is None:
        return Report("TOO_LARGE", f"The file is larger than {LIMITS.file_size} bytes.")
    result = analyze(data, str(program.getName()), LIMITS)
    version = result["version"]
    report = Report(result["status"], result["message"], version["structure"], version["integrity"], result)
    if result["status"] not in ("OK", "PARTIAL"):
        return report
    report.problems = [_issue_text(issue) for issue in result["issues"]]
    calls = _Loader(program, data, result, monitor)
    if not calls.find():
        report.structure = "LIKELY"
        report.message = f"Nothing was labeled: {calls.problem}"
        return report
    report.loader = calls.loader
    _match_names(report, calls)
    tables = _checked_tables(program, report, calls.tables)
    _plan_slots(report, tables)
    _plan_warnings(program, report)
    return report


def _raw_name(block):
    return bytes.fromhex(block["name_utf8_hex"]) if "name_utf8_hex" in block else block["name"].encode("utf-8")


def _shown(raw):
    return literal({"type": "str", "value": raw.decode("utf-8", "replace")}, 200)


def _issue_text(issue):
    where = f" in module {_shown(issue['module'].encode('utf-8', 'replace'))}" if issue["module"] else ""
    return f"{issue['message']} ({issue['code']}{where})"


class _Loader:
    """The function that all modules call with the address of their table and their name."""

    def __init__(self, program, data, result, monitor):
        self.program, self.data, self.result, self.monitor = program, data, result, monitor
        self.memory, self.listing = program.getMemory(), program.getListing()
        self.references = program.getReferenceManager()
        self.space = program.getAddressFactory().getDefaultAddressSpace()
        self.name_register = program.getRegister("R8")
        self.table_register = program.getRegister("RDX")
        self.loader, self.problem = None, ""
        self.tables = defaultdict(set)  # raw name -> table addresses, None if unknown
        self.unnamed = []  # calls whose name could not be read
        self.only_values = {}  # (function address, register name) -> address or None

    def find(self):
        names = {_raw_name(block) for block in self.result["blocks"]} - {b""}
        reached = defaultdict(set)  # function address -> names passed to it
        for name, text in self._strings(names):
            for reference in self.references.getReferencesTo(text):
                call = self._call_after(reference.getFromAddress())
                if call and self._value(call, self.name_register) == text:
                    reached[self._target(call)].add(name)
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
        text = self._value(call, self.name_register)
        name = self._string_at(text) if text else None
        if name is None:
            self.unnamed.append(call.getAddress())
        else:
            self.tables[name].add(self._value(call, self.table_register))

    def _strings(self, names):
        """Addresses where one of the names is a complete C string, outside the blob."""
        start = self.result["blob"]["file_offset"]
        end = start + self.result["blob"]["size"]
        for name, offset in c_strings(self.data, names):
            self.monitor.checkCancelled()
            if not start <= offset < end:
                for address in self.memory.locateAddressesForFileOffset(offset):
                    yield name, address

    def _string_at(self, address):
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

    def _call_after(self, address):
        """The next direct call that always runs after the instruction at this address."""
        instruction = self.listing.getInstructionAt(address)
        for _ in range(_MAX_STEPS):
            if instruction is None:
                return None
            flow, target = instruction.getFlowType(), self._target(instruction)
            if target and (flow.isCall() or self.program.getFunctionManager().getFunctionAt(target)):
                return instruction
            following = target or instruction.getFallThrough()
            if flow.isCall() or flow.isConditional() or following is None:
                return None
            instruction = self.listing.getInstructionAt(following)
        return None

    @staticmethod
    def _target(instruction):
        """Where a direct call or an unconditional jump goes."""
        flow = instruction.getFlowType()
        if not (flow.isCall() or flow.isJump() and flow.isUnConditional()) or flow.isComputed():
            return None
        flows = instruction.getFlows()
        return flows[0] if len(flows) == 1 else None

    def _value(self, call, register):
        """The address that a register holds at a call, if the code shows it beyond doubt.

        Goes back as long as there is only one way to get to an instruction. Where that ends,
        the value is still certain if the function gives the register only one value.
        """
        instruction = call
        for _ in range(_MAX_STEPS):
            instruction = self._only_way_to(instruction)
            if instruction is None:
                break
            if instruction.getFlowType().isCall():
                if str(register.getName()) not in _PRESERVED:
                    return None
            elif self._writes(instruction, register):
                source = self._source(instruction, register)
                if not isinstance(source, Register):
                    return source
                register = source
        return self._only_value(call, register)

    def _only_way_to(self, instruction):
        """The one instruction that runs before this one, None if there are more or it is unknown."""
        address = instruction.getAddress()
        ways = {reference.getFromAddress(): reference.getReferenceType()
                for reference in self.references.getReferencesTo(address) if reference.getReferenceType().isFlow()}
        if self.program.getFunctionManager().getFunctionAt(address) or any(kind.isCall() for kind in ways.values()):
            return None
        before = self.listing.getInstructionBefore(address)
        places = set(ways)
        if before is not None and before.getFallThrough() == address:
            places.add(before.getAddress())
        return self.listing.getInstructionAt(places.pop()) if len(places) == 1 else None

    @staticmethod
    def _writes(instruction, register):
        return any(isinstance(item, Register) and item.getBaseRegister() == register
                   for item in instruction.getResultObjects())

    def _source(self, instruction, register):
        """What the instruction puts into the register: an address, a register or None."""
        if instruction.getNumOperands() != 2 or instruction.getRegister(0) != register:
            return None
        source = instruction.getOpObjects(1)
        if len(source) == 1:
            mnemonic = str(instruction.getMnemonicString())
            if mnemonic == "LEA" and isinstance(source[0], Scalar):  # [rip + x], already added up
                return self.space.getAddress(source[0].getUnsignedValue())
            if mnemonic == "MOV" and isinstance(source[0], Register):
                return source[0]
            if mnemonic == "MOV" and isinstance(source[0], Address):
                return self._constant_pointer(source[0])
        return None

    def _constant_pointer(self, address):
        """The address stored in read-only memory. GCC uses such pointers (".refptr")."""
        block = self.memory.getBlock(address)
        if block is None or block.isWrite() or not block.isInitialized():
            return None
        try:
            return self.space.getAddress(self.memory.getLong(address) & 0xFFFF_FFFF_FFFF_FFFF)
        except jpype.JException:  # not completely in memory
            return None

    def _only_value(self, call, register):
        """The one address that a function ever puts into a register that calls preserve."""
        function = self.program.getFunctionManager().getFunctionContaining(call.getAddress())
        if function is None or str(register.getName()) not in _PRESERVED:
            return None
        key = function.getEntryPoint(), str(register.getName())
        if key not in self.only_values:
            values = {self._source(instruction, register)
                      for instruction in self.listing.getInstructions(function.getBody(), True)
                      if self._writes(instruction, register) and not self._leaves(instruction)}
            value = next(iter(values)) if len(values) == 1 else None
            self.only_values[key] = None if isinstance(value, Register) else value
        return self.only_values[key]

    def _leaves(self, instruction):
        """Whether the function ends right after this, so it only restores the register."""
        for _ in range(_MAX_STEPS):
            if instruction is None or instruction.getFlowType().isCall():
                return False
            if instruction.getFlowType().isTerminal():
                return True
            following = instruction.getFallThrough()
            instruction = self.listing.getInstructionAt(following) if following else None
        return False


def _match_names(report, calls):
    """The loader calls and the blob must name the same modules."""
    in_blob = [_raw_name(block) for block in report.result["blocks"]]
    unknown = [f"The program loads a module {_shown(name)} that is not in the blob."
               for name in sorted(set(calls.tables) - set(in_blob))]
    unloaded = [f"No call loads the block {_shown(name)}." for name in in_blob if name not in calls.tables]
    unread = [f"The module name of the call at {address} could not be read." for address in calls.unnamed]
    twice = ["Two blocks have the same name."] if len(set(in_blob)) != len(in_blob) else []
    found = unknown + unloaded + unread + twice
    if found:
        report.problems += found
        report.status, report.structure = "PARTIAL", "LIKELY"
        report.message = "The blob and the code do not agree on the modules; see the problems."
    elif not report.result["issues"]:
        report.structure = "CONFIRMED"


def _checked_tables(program, report, found):
    """Block number -> table address, for the tables that are beyond doubt."""
    tables, seen = {}, set()
    for number, block in enumerate(report.result["blocks"]):
        name = _raw_name(block)
        places = found.get(name)
        if not places:
            continue
        if name in seen:
            report.skipped.append(Skipped(block["name"], "two blocks have this name"))
            continue
        seen.add(name)
        reason = _table_problem(program, places, block["count"])
        if reason:
            report.skipped.append(Skipped(block["name"], reason))
        else:
            tables[number] = next(iter(places))
    blocks = report.result["blocks"]
    ordered = sorted(tables, key=lambda n: tables[n].getOffset())
    overlapping, reach, holder = set(), -1, None
    for number in ordered:
        start = tables[number].getOffset()
        if start < reach:
            overlapping |= {number, holder}
        end = start + POINTER * blocks[number]["count"]
        if end > reach:
            reach, holder = end, number
    for number in sorted(overlapping):
        report.skipped.append(Skipped(blocks[number]["name"], "its table overlaps another table"))
        del tables[number]
    report.tables = {blocks[number]["name"]: address for number, address in tables.items()}
    return tables


def _table_problem(program, places, count):
    if None in places:
        return "the code does not show the address of its table directly"
    if len(places) != 1:
        return "it is loaded into different tables"
    address = next(iter(places))
    if address.getOffset() % POINTER:
        return "its table is not aligned"
    memory = program.getMemory()
    block = memory.getBlock(address)
    if (block is None or not block.isWrite() or block.isExecute() or block.isOverlay() or block.isArtificial()
            or block.getEnd().subtract(address) + 1 < POINTER * count):
        return "its table is not in writable data of the program"
    return None


def _plan_slots(report, tables):
    blocks = report.result["blocks"]
    spaces = namespaces([block["name"] for block in blocks])
    for number, table in sorted(tables.items()):
        block = blocks[number]
        names = labels([constant["value"] for constant in block["constants"]])
        for constant, name in zip(block["constants"], names):
            index = constant["index"]
            report.slots.append(Slot(
                table.add(POINTER * index), block["name"], spaces[number], index, name,
                comment(constant["value"], block["name"], index, report.structure, report.integrity, report.status)))


def _plan_warnings(program, report):
    if report.status == "OK":
        return
    blob = report.result["blob"]
    memory = program.getMemory()

    def place(offset):
        found = memory.locateAddressesForFileOffset(blob["file_offset"] + offset)
        return found[0] if len(found) else None

    start = place(0)
    if start is None:
        return
    texts = [(start, f"{report.status} RESULT: {len(report.problems)} problems; constants may be missing or damaged")]
    issues = report.result["issues"]
    for issue, text in zip(issues, report.problems):
        texts.append((place(issue["offset"] or 0) or start, text))
    texts += [(start, text) for text in report.problems[len(issues):]]
    together = {}
    for address, text in texts[:_MAX_WARNINGS]:
        together[address] = f"{together[address]} | {text}" if address in together else text
    report.warnings = list(together.items())


# Writing


def _status_text(report):
    return (f"{report.status}; structure {report.structure}; integrity {report.integrity}; "
            f"{len(report.slots)} constants in {len(report.tables)} modules")


def write_plan(program, report, monitor=TaskMonitor.DUMMY):
    """Write what is missing. Names and comments that are already there always stay."""
    if not report.slots:
        return
    table, listing = program.getSymbolTable(), program.getListing()
    new_labels, new_comments = [], []
    for slot in report.slots:
        present = [symbol for symbol in table.getSymbols(slot.address) if not symbol.isDynamic()]
        if not present:
            new_labels.append(slot)
        elif not any(_is_ours(symbol, slot) for symbol in present):
            report.kept_labels += 1
        text = listing.getComment(CommentType.REPEATABLE, slot.address)
        if text is None:
            new_comments.append(slot)
        elif str(text) != slot.comment:
            report.kept_comments += 1
    marks = program.getBookmarkManager()
    new_marks = [(address, text) for address, text in report.warnings
                 if marks.getBookmark(address, BookmarkType.WARNING, CATEGORY) is None]
    options = program.getOptions(Program.PROGRAM_INFO)
    status = _status_text(report)
    new_status = str(options.getString(STATUS_OPTION, "")) != status
    if not (new_labels or new_comments or new_marks or new_status):
        return

    transaction, done = program.startTransaction("Label Nuitka constants"), False
    try:
        spaces = {}
        for slot in new_labels:
            monitor.checkCancelled()
            if slot.namespace not in spaces:
                parent = table.getOrCreateNameSpace(program.getGlobalNamespace(), NAMESPACE, SourceType.ANALYSIS)
                spaces[slot.namespace] = table.getOrCreateNameSpace(parent, slot.namespace, SourceType.ANALYSIS)
            table.createLabel(slot.address, slot.label, spaces[slot.namespace], SourceType.ANALYSIS)
        for slot in new_comments:
            monitor.checkCancelled()
            listing.setComment(slot.address, CommentType.REPEATABLE, slot.comment)
        for address, text in new_marks:
            marks.setBookmark(address, BookmarkType.WARNING, CATEGORY, text)
        if new_status:
            _write_status(options, status)
        done = True
    finally:
        program.endTransaction(transaction, done)
    report.labeled, report.commented, report.changed = len(new_labels), len(new_comments), True


def _is_ours(symbol, slot):
    return str(symbol.getName(True)) == f"{NAMESPACE}::{slot.namespace}::{slot.label}"


def _write_status(options, status):
    options.setString(STATUS_OPTION, status)
