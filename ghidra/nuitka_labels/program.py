"""Label the constants and name the functions of a Nuitka program in Ghidra.

First a plan is made, and making it changes nothing. Writing happens afterwards in one
transaction. Whatever is in doubt is left alone and reported. No symbols are needed.
"""

from collections import Counter
from dataclasses import dataclass, field

import jpype
from ghidra.app.plugin.core.analysis import AnalysisWorker, AutoAnalysisManager
from ghidra.program.model.listing import BookmarkType, CommentType, Program
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import TaskMonitor

from nuitka_constants import Limits, analyze

from .functions import FunctionFinder
from .indicators import defang, find
from .loader import Loader, original_file, raw_name
from .modules import GROUPS, KNOWN_LIBRARY, STDLIB, USER_CANDIDATE, classify
from .text import comment, disarm, escape, labels, literal, namespaces, unique

NAMESPACE = "nuitka"
CATEGORY = "Nuitka"
STATUS_OPTION = "Nuitka constants"
POINTER = 8
LIMITS = Limits()
_MAX_WARNINGS = 50
_SHOWN_INDICATORS = 50
_MARK_LIMIT = 500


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
class Module:
    name: str
    group: str  # STDLIB, KNOWN_LIBRARY or USER_CANDIDATE; from the name only
    why: str
    compiled: bool  # false for modules that are stored as bytecode
    functions: int = 0


@dataclass
class Indicator:
    address: object  # None if the table of the module is not known
    module: str  # empty for the shared constants
    library: bool
    kind: str
    text: str  # not defanged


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
    functions: list = field(default_factory=list)
    without_code: list = field(default_factory=list)  # (module, qualname) of functions that only return a constant
    not_understood: int = 0  # calls that create a function, but not clear which
    modules: list = field(default_factory=list)  # the ones to look at first come first
    unnamed_modules: int = 0  # stored as bytecode, but the name was not found
    indicators: list = field(default_factory=list)
    labeled: int = 0
    commented: int = 0
    kept_labels: int = 0
    kept_comments: int = 0
    named: int = 0
    created: int = 0  # functions that Ghidra did not recognize; they are named, too
    kept_functions: int = 0
    marked: int = 0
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
        counts = Counter(item.certainty for item in self.functions)
        lines.append("functions: " + (", ".join(f"{count} {certainty}" for certainty, count in sorted(counts.items())) or "none")
                     + f", {len(self.without_code)} without code of their own, {self.not_understood} not understood")
        lines += self._module_lines() + self._indicator_lines()
        lines.append(f"{self.named} functions named, {self.created} of them created, "
                     f"{self.kept_functions} names of others kept, {self.marked} bookmarks")
        lines.append(f"{self.labeled} labels and {self.commented} comments written, "
                     f"{self.kept_labels} names and {self.kept_comments} comments of others kept")
        return "\n".join(lines)

    def _module_lines(self):
        lines = ["modules, sorted by name only (a program can call its own module like a library):"] if self.modules else []
        for group in GROUPS:
            for compiled in (True, False):
                members = [escape(m.name, backslash=False) + (f" ({m.functions} function{'s' if m.functions > 1 else ''})" if m.functions else "")
                           for m in self.modules if (m.group, m.compiled) == (group, compiled)]
                if members:
                    lines.append(f"  {group}, {'compiled' if compiled else 'bytecode'}, {len(members)}: {', '.join(members)}")
        if self.unnamed_modules:
            lines.append(f"  {self.unnamed_modules} module{'s' if self.unnamed_modules > 1 else ''} stored as bytecode without a name")
        return lines

    def _indicator_lines(self):
        lines = [f"{len(self.indicators)} URLs, addresses, paths and registry keys, defanged:"] if self.indicators else []
        lines += [f"  {item.address or 'no address'} {item.kind}: {_mark_text(item)}" for item in self.indicators[:_SHOWN_INDICATORS]]
        if len(self.indicators) > _SHOWN_INDICATORS:
            lines.append(f"  ... and {len(self.indicators) - _SHOWN_INDICATORS} more, see the bookmarks")
        return lines


def label_program(program, dry_run=False, monitor=TaskMonitor.DUMMY):
    report = make_plan(program, monitor)
    if not dry_run:
        write_plan(program, report, monitor)
    return report


# Planning


def make_plan(program, monitor=TaskMonitor.DUMMY):
    data = original_file(program, LIMITS.file_size)
    if data is None:
        return Report("TOO_LARGE", f"The file is larger than {LIMITS.file_size} bytes.")
    result = analyze(data, str(program.getName()), LIMITS)
    version = result["version"]
    report = Report(result["status"], result["message"], version["structure"], version["integrity"], result)
    if result["status"] not in ("OK", "PARTIAL"):
        return report
    report.problems = [_issue_text(issue) for issue in result["issues"]]
    calls = Loader(program, data, result, monitor)
    if not calls.find():
        report.structure = "LIKELY"
        report.message = f"Nothing was labeled: {calls.problem}"
        _plan_modules(report, {})
        _plan_indicators(report, {})
        return report
    report.loader = calls.loader
    _match_names(report, calls)
    tables = _checked_tables(program, report, calls.tables)
    spaces = namespaces([block["name"] for block in result["blocks"]])
    _plan_slots(report, tables, spaces)
    _plan_modules(report, _plan_functions(program, report, calls, tables, spaces, monitor))
    _plan_indicators(report, tables)
    _plan_warnings(program, report)
    return report


def _shown(raw):
    return literal({"type": "str", "value": raw.decode("utf-8", "replace")}, 200)


def _issue_text(issue):
    where = f" in module {_shown(issue['module'].encode('utf-8', 'replace'))}" if issue["module"] else ""
    return f"{issue['message']} ({issue['code']}{where})"


def _match_names(report, calls):
    """The loader calls and the blob must name the same modules."""
    in_blob = [raw_name(block) for block in report.result["blocks"]]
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
        name = raw_name(block)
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
            tables[number] = next(iter(places - {None}))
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
    places = places - {None}  # one call that shows the table is enough
    if not places:
        return "the code does not show the address of its table directly"
    if len(places) != 1:
        return "it is loaded into different tables"
    address = next(iter(places))
    if address.getOffset() % POINTER:
        return "its table is not aligned"
    left = POINTER * count
    while left > 0:  # Ghidra cuts some data into several blocks
        block = program.getMemory().getBlock(address)
        if block is None or not block.isWrite() or block.isExecute() or block.isOverlay() or block.isArtificial():
            return "its table is not in writable data of the program"
        left -= block.getEnd().subtract(address) + 1
        address = block.getEnd().next()
        if address is None and left > 0:
            return "its table is not in writable data of the program"
    return None


def _plan_slots(report, tables, spaces):
    blocks = report.result["blocks"]
    for number, table in sorted(tables.items()):
        block = blocks[number]
        names = labels([constant["value"] for constant in block["constants"]])
        for constant, name in zip(block["constants"], names):
            index = constant["index"]
            report.slots.append(Slot(
                table.add(POINTER * index), block["name"], spaces[number], index, name,
                comment(constant["value"], block["name"], index, report.structure, report.integrity, report.status)))


def _plan_functions(program, report, calls, tables, spaces, monitor):
    """Returns the names of the modules that are stored as bytecode, by their index."""
    finder = FunctionFinder(program, calls.flow, calls, report.result, tables, monitor)
    # A damaged blob can give a wrong name twice, so nothing is certain then.
    found = finder.find(certain=report.structure == "CONFIRMED")
    report.without_code, report.not_understood = finder.without_code, finder.not_understood
    space = {block["name"]: name for block, name in zip(report.result["blocks"], spaces)}
    named = [item for item in found if item.name]
    paths = ["::".join((NAMESPACE, space.get(item.module, "shared"), *item.path, item.name)) for item in named]
    for item, path in zip(named, unique(paths)):
        item.path = tuple(path.split("::"))
    if report.status != "OK":
        for item in found:
            item.comment = f"{report.status} RESULT, may be damaged\n{item.comment}"
    report.functions = found
    return finder.bytecode_modules()


def _plan_modules(report, stored):
    """All modules. Doubt about a name never removes one, it is counted then."""
    counts = Counter(item.module for item in report.functions if item.kind != "module")
    for block in report.result["blocks"]:
        if block["name"] == ".bytecode":
            report.unnamed_modules += block["count"] - len(stored)
        elif block["name"]:
            report.modules.append(Module(block["name"], *classify(block["name"], True), True, counts[block["name"]]))
    report.modules += [Module(name, *classify(name, False), False) for name in stored.values()]
    report.modules.sort(key=lambda m: (_rank(m.name, m.group), not m.compiled, m.name))


def _rank(name, group):
    """The main program first, then what may be the user's, then libraries."""
    return 0 if name == "__main__" else 1 + (USER_CANDIDATE, "", KNOWN_LIBRARY, STDLIB).index(group)


def _plan_indicators(report, tables):
    found = []
    for number, block in enumerate(report.result["blocks"]):
        name = block["name"]
        group = classify(name, True)[0] if name else ""
        for constant in block["constants"]:
            address = tables[number].add(POINTER * constant["index"]) if number in tables else None
            found += [(_rank(name, group), Indicator(address, name, group in (KNOWN_LIBRARY, STDLIB), kind, text))
                      for kind, text in find(constant["value"])]
    found.sort(key=lambda item: item[0])  # stable: the order of the constants stays
    report.indicators = [item for _, item in found]


def _mark_text(item):
    where = escape(item.module, backslash=False) or "shared constants"
    return disarm(f"{where}: {defang(item.kind, item.text)}"[:_MARK_LIMIT])


def _marks(report):
    """(address, category) -> text. One slot can hold more than one URL."""
    marks = {}
    for item in report.indicators:
        if item.address is not None:
            place = item.address, f"{CATEGORY} {item.kind}{' (library)' if item.library else ''}"
            text = _mark_text(item)
            marks[place] = f"{marks[place]} | {text}"[:_MARK_LIMIT] if place in marks else text
    return marks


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
            f"{len(report.slots)} constants in {len(report.tables)} modules, "
            f"{sum(bool(item.name) for item in report.functions)} functions")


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
    functions = program.getFunctionManager()
    new_functions, new_names, new_notes = [], [], []
    for item in report.functions:
        function = functions.getFunctionAt(item.address)
        symbol = function.getSymbol() if function else table.getPrimarySymbol(item.address)
        if function is None and symbol is not None and symbol.getSource() != SourceType.DEFAULT:
            report.kept_functions += 1  # a label of the user
            continue
        if function is None:
            new_functions.append(item)
        if item.name and (function is None or symbol.getSource() == SourceType.DEFAULT):
            new_names.append(item)
        elif item.name and str(symbol.getName(True)) != "::".join(item.path):
            report.kept_functions += 1
        text = listing.getComment(CommentType.PLATE, item.address)
        if text is None:
            new_notes.append(item)
        elif str(text) != item.comment:
            report.kept_comments += 1
    marks = program.getBookmarkManager()
    new_marks = [(address, BookmarkType.WARNING, CATEGORY, text) for address, text in report.warnings]
    new_marks += [(address, BookmarkType.INFO, category, text) for (address, category), text in _marks(report).items()]
    new_marks = [mark for mark in new_marks if marks.getBookmark(*mark[:3]) is None]
    options = program.getOptions(Program.PROGRAM_INFO)
    status = _status_text(report)
    new_status = str(options.getString(STATUS_OPTION, "")) != status
    if not (new_labels or new_comments or new_names or new_notes or new_marks or new_status):
        return

    def write():
        spaces = {(): program.getGlobalNamespace()}

        def space(path):
            if path not in spaces:
                spaces[path] = table.getOrCreateNameSpace(space(path[:-1]), path[-1], SourceType.ANALYSIS)
            return spaces[path]

        for slot in new_labels:
            monitor.checkCancelled()
            table.createLabel(slot.address, slot.label, space((NAMESPACE, slot.namespace)), SourceType.ANALYSIS)
        for item in new_functions:
            functions.createFunction(None, item.address, item.body, SourceType.DEFAULT)
        for item in new_names:
            monitor.checkCancelled()
            functions.getFunctionAt(item.address).getSymbol().setNameAndNamespace(
                item.path[-1], space(item.path[:-1]), SourceType.ANALYSIS)
        for item in new_notes:
            listing.setComment(item.address, CommentType.PLATE, item.comment)
        for slot in new_comments:
            monitor.checkCancelled()
            listing.setComment(slot.address, CommentType.REPEATABLE, slot.comment)
        for mark in new_marks:
            marks.setBookmark(*mark)
        if new_status:
            _write_status(options, status)

    transaction, done = program.startTransaction("Name Nuitka constants and functions"), False
    try:
        if new_functions:
            _without_analysis(program, write, monitor)
        else:
            write()
        done = True
    finally:
        program.endTransaction(transaction, done)
    report.labeled, report.commented = len(new_labels), len(new_comments)
    report.named, report.created = len(new_names), len(new_functions)
    report.marked = sum(mark[1] == BookmarkType.INFO for mark in new_marks)
    report.changed = True


def _without_analysis(program, write, monitor):
    """In the GUI, a new function starts the auto analysis, which would need an Undo of its own."""
    def callback(*_):
        write()
        return True

    worker = jpype.JProxy(AnalysisWorker, dict={"analysisWorkerCallback": callback, "getWorkerName": lambda: "Nuitka"})
    AutoAnalysisManager.getAnalysisManager(program).scheduleWorker(worker, None, False, monitor)


def _is_ours(symbol, slot):
    return str(symbol.getName(True)) == f"{NAMESPACE}::{slot.namespace}::{slot.label}"


def _write_status(options, status):
    options.setString(STATUS_OPTION, status)
