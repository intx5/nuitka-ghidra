"""Find the Python name of compiled functions.

Nuitka creates every Python function with a call that gets the address of its code, its name
and its code object. Generators, coroutines and async generators have a second function with
the real code, which another call gets in the same way. The code object holds the name again,
stored apart from the first one, so the two can confirm each other.

Only constants and calls are used, no symbols. Nothing is changed here.
"""

from collections import defaultdict
from dataclasses import dataclass

import jpype

from ghidra.app.cmd.function import CreateFunctionCmd

from .modules import classify
from .text import comment_text, identifier, signature

_PLACES = ("RCX", "RDX", "R8", "R9", 0x20, 0x28, 0x30, 0x38, 0x40, 0x48)
_FLAGS = {0x20: "generator", 0x80: "coroutine", 0x200: "async_generator"}
_POINTER = 8
_ENTRY_WORDS = 16
# How the entries of the table of modules look, by the word that points to the start function:
# distance between entries, and the word with the index and the size of the bytecode.
_TABLES = {1: (32, 2), 7: (128, 13)}
_MAX_MODULES = 100_000


@dataclass(frozen=True)
class Python:
    """One Python function as the program describes it."""

    module: str
    name: str
    qualname: str
    line: int
    kind: str  # function, or generator, coroutine, async_generator for the body of one
    signature: str
    agrees: object  # True: the code object has the same name, False: another one, None: unknown
    code_name: str = ""


@dataclass
class FunctionName:
    address: object
    certainty: str  # CONFIRMED, LIKELY, SHARED, CONTRADICTION
    module: str
    path: tuple  # namespaces below the one of the module
    name: str  # empty if the function gets no name
    comment: str
    kind: str
    body: object = None  # the code of a function that Ghidra did not recognize; it must be created


class FunctionFinder:
    def __init__(self, program, flow, loader, result, tables, monitor):
        self.program, self.flow, self.loader, self.monitor = program, flow, loader, monitor
        self.listing, self.references = program.getListing(), program.getReferenceManager()
        self.functions, self.memory = program.getFunctionManager(), program.getMemory()
        self.blocks = result["blocks"]
        self.slots = {tables[number].getOffset() + _POINTER * constant["index"]: (block["name"], constant["value"])
                      for number, block in enumerate(self.blocks) if number in tables for constant in block["constants"]}
        self.codes, self.homes = {}, {}
        self.entries = {}  # word of the start function -> an entry of the table of modules
        self.created = defaultdict(list)  # function address -> Python
        self.unclear = defaultdict(int)  # function address -> other uses of the address
        self.without_code = []
        self.unrecognized = {}  # function address -> its code, if Ghidra has no function there
        self.not_understood = 0  # calls of the creating functions

    def find(self, certain):
        """Names for all functions, in the order of their addresses.

        Without `certain`, no name is more than LIKELY, however well it is confirmed.
        """
        self.certain = certain
        self._find_homes()
        creators, others = defaultdict(list), defaultdict(set)
        for function in self.functions.getFunctions(True):
            self.monitor.checkCancelled()
            entry = function.getEntryPoint()
            for call, shape, place in self._uses(entry):
                if shape:
                    creators[self.loader.target(call)].append((call, shape))
                else:
                    self.unclear[entry] += 1
                    others[entry].add(place)
        for creator, calls in creators.items():
            # Other functions can get a function and a text, too. Only the creating ones get a
            # code object that confirms the name.
            shapes = {shape for call, shape in calls if self._agrees(call, shape)}
            if not shapes:
                continue
            for reference in self.references.getReferencesTo(creator):
                self.monitor.checkCancelled()
                call = self.listing.getInstructionAt(reference.getFromAddress())
                if call is not None and reference.getReferenceType().isFlow():
                    self._read(call, next(iter(shapes)) if len(shapes) == 1 else None)
        self._read_specialized(others)
        self._drop_doubtful()
        found = [self._judge(entry, pythons) for entry, pythons in self.created.items()]
        found += self._module_starts()
        found.sort(key=lambda item: item.address)
        return found

    # The calls

    def _uses(self, entry):
        """(call, shape, function) for all code that takes the address of a function.

        Without a call, both are false. The shape is empty if the call does not create a function.
        """
        for reference in self.references.getReferencesTo(entry):
            if reference.getReferenceType().isFlow():
                continue
            call = self._creating_call(reference.getFromAddress())
            if call is not None:
                place = self._function_start(self.listing.getInstructionAt(reference.getFromAddress()))
                yield call, call and self._shape(call, entry.getOffset()), place

    def _creating_call(self, address):
        """The call after an instruction that takes the address of a function; None if it is data."""
        instruction = self.listing.getInstructionAt(address)
        if instruction is None:
            return None
        return self.loader.call_after(address) or False

    def _shape(self, call, entry):
        """How many arguments stand before the name, seen from the code address: 1 or 2.

        A function is created with (code, name, ...), the body of a generator with
        (code, module, name, ...). Coroutines have one more argument in front.
        """
        for position in range(3):
            if self.flow.argument(call, _PLACES[position]) == ("num", entry):
                for distance in (1, 2):
                    if self._text(self.flow.argument(call, _PLACES[position + distance])) is not None:
                        return position, distance
        return None

    def _agrees(self, call, shape):
        python = self._python(call, sum(shape), shape[1] == 2)
        return python is not None and python.agrees

    def _constant(self, value, kind):
        if value and value[0] == "load" and value[1] in self.slots:
            module, constant = self.slots[value[1]]
            if constant["type"] == kind:
                return module, constant
        return None

    def _text(self, value):
        found = self._constant(value, "str")
        return found and found[1]["value"]

    def _read(self, call, shape):
        if shape is None:
            self.not_understood += 1
            return
        position, distance = shape
        code = self.flow.argument(call, _PLACES[position])
        entry = self.flow.address(code[1]) if code and code[0] == "num" and code[1] else None
        python = None
        if code and code[0] == "num" and (
                entry is None or self.functions.getFunctionAt(entry) or self._is_unrecognized(entry)):
            python = self._python(call, position + distance, distance == 2)
        if python is None:
            self.not_understood += 1
        elif entry is None:
            if (python.module, python.qualname) not in self.without_code:
                self.without_code.append((python.module, python.qualname))
        elif python not in self.created[entry]:
            self.created[entry].append(python)

    def _is_unrecognized(self, entry):
        """Whether there is code that belongs to no function, as Ghidra leaves very small functions."""
        if entry not in self.unrecognized:
            if self.listing.getInstructionAt(entry) is None or self.functions.getFunctionContaining(entry):
                return False
            body = CreateFunctionCmd.getFunctionBody(self.program, entry, self.monitor)
            if (self.functions.getFunctionsOverlapping(body).hasNext()
                    or any(body.intersects(other) for other in self.unrecognized.values())):
                return False
            self.unrecognized[entry] = body
        return True

    def _drop_doubtful(self):
        """A function is only created if its name is beyond doubt."""
        for entry in self.unrecognized:
            pythons = self.created.pop(entry, [])
            self.unclear[entry] = sum(not shape for _, shape, _ in self._uses(entry))
            if pythons and self._judge(entry, pythons).certainty == "CONFIRMED":
                self.created[entry] = pythons
            else:
                self.not_understood += len(pythons)

    def _read_specialized(self, others):
        """Bodies that are not created by a call with their address.

        If a program creates only one generator, MSVC makes a version of Nuitka_Generator_New for
        it that knows the address. That is certain if this version is called in one place, by a
        Python function, and names no other function. GCC puts the whole creating function into
        its only caller. Then only the one code object of a generator there tells the name.
        """
        known = set(self.created) | set(self.starts)
        inside = defaultdict(set)
        for entry, places in others.items():
            for place in places:
                inside[place].add(entry)
        for entry, places in others.items():
            place = next(iter(places))
            if entry in self.created or len(places) != 1 or place is None or len(inside[place]) != 1:
                continue
            if place in known:
                code = self._codes_inside(place)
                if code and code[1]["execution"] != "normal":
                    self.created[entry].append(self._from_code(*code))
                continue
            references = list(self.references.getReferencesTo(place))
            calls = [self.listing.getInstructionAt(reference.getFromAddress()) for reference in references
                     if reference.getReferenceType().isCall()]
            if len(calls) != 1 or calls[0] is None or self._function_start(calls[0]) not in known:
                continue
            code = self._codes_inside(place)
            for position in range(5):
                python = self._python(calls[0], position, True, code)
                if python and python.agrees:
                    self.created[entry].append(python)
                    self.unclear[entry] = 0
                    break

    def _codes_inside(self, start):
        """The code object that a function uses, if it is only one. Generators come first."""
        found = []
        for instruction in self.listing.getInstructions(self.flow.body(start), True):
            for reference in instruction.getReferencesFrom():
                if reference.getReferenceType().isRead():
                    code = self._code(("load", reference.getToAddress().getOffset()))
                    if code and code not in found:
                        found.append(code)
        found = [code for code in found if code[1]["execution"] != "normal"] or found
        return found[0] if len(found) == 1 else None

    @staticmethod
    def _from_code(module, value):
        """A body of which only the code object is known, so nothing confirms the name."""
        return Python(module, value["name"], value["qualname"], value["line"], value["execution"],
                      signature(value["qualname"], value), None, value["qualname"])

    def _python(self, call, position, is_body, known=None):
        """The function that is described by the arguments (name, qualname, code object).

        GCC leaves out the qualname if it is NULL in all calls. Then the code object follows the name.
        `known` is a code object to use if the call does not pass one.
        """
        values = [self.flow.argument(call, _PLACES[position + n]) for n in range(3)]
        name = self._constant(values[0], "str")
        if name is None:
            return None
        qualname = self._constant(values[1], "str")
        left_out = self._code(values[1]) if qualname is None else None
        code_object = left_out or self._code(values[2]) or known
        text = name[1]["value"]
        full = qualname[1]["value"] if qualname else text if left_out or values[1] == ("num", 0) else None
        agrees = None
        if code_object:
            _, constant = code_object
            agrees = constant["name"] == text and (full or constant["qualname"]) == constant["qualname"]
            if is_body and constant["execution"] == "normal":
                agrees = False
            full = full or constant["qualname"]
        elif full is None:
            return None
        module = next((found[0] for found in (code_object, qualname, name) if found and found[0]), None)
        if module is None:
            module = self.homes.get(self._function_start(call), "")
        value = code_object[1] if code_object else None
        kind = "function" if not is_body else value["execution"] if value else "generator"
        return Python(module, text, full, value["line"] if value else 0, kind, signature(full, value), agrees,
                      value["qualname"] if value else "")

    def _function_start(self, instruction):
        return self.flow.start(instruction.getAddress())

    # Code objects

    def _code(self, value):
        """(module, code object) for an argument."""
        found = self._constant(value, "code")
        if found or value is None:
            return found
        if value[0] == "call":  # a function that completes the constant (4.x)
            call = self.listing.getInstructionAt(self.flow.address(value[1]))
            for place in _PLACES[:4]:
                if found := self._constant(self.flow.argument(call, place), "code"):
                    return found
        if value[0] == "load":  # a variable that is filled when the module starts (2.x)
            if value[1] not in self.codes:
                self.codes[value[1]] = self._variable(self.flow.address(value[1]))
            return self.codes[value[1]]
        return None

    def _variable(self, address):
        """The code object that a variable gets, if it is written in one place only."""
        writes = [reference.getFromAddress() for reference in self.references.getReferencesTo(address)
                  if reference.getReferenceType().isWrite()] if address else []
        if len(writes) != 1:
            return None
        store = self.listing.getInstructionAt(writes[0])
        source = store.getRegister(1) if store is not None and store.getNumOperands() == 2 else None
        value = self.flow.before(store, str(source.getName())) if source else None
        if not value or value[0] != "call":
            return None
        call = self.listing.getInstructionAt(self.flow.address(value[1]))
        # makeCodeObject(filename, line, flags, name, qualname, varnames, freevars, argcount, kwonly, posonly)
        name = self._constant(self.flow.argument(call, _PLACES[3]), "str")
        if name is None:  # most variables hold something else; the arguments on the stack take longer to find
            return None
        places = self._places_of_counts(call)
        line, flags, qualname, varnames, *counts = [
            self.flow.argument(call, place) for place in (*_PLACES[1:3], *_PLACES[4:6], *places)]
        qualname, names = self._constant(qualname, "str"), self._constant(varnames, "tuple")
        numbers = [item[1] if item and item[0] == "num" else None for item in (line, flags, *counts)]
        line, flags, argcount, kwonly, posonly = (*numbers, None, None, None)[:5]
        if qualname is None or line is None or flags is None or counts and argcount is None:
            return None
        items = [item.get("value", "") for item in names[1]["items"]] if names else []
        execution = next((kind for bit, kind in _FLAGS.items() if flags & bit), "normal")
        return next((found[0] for found in (qualname, name, names) if found and found[0]), ""), {
            "type": "code", "kind": "function", "name": name[1]["value"], "qualname": qualname[1]["value"], "line": line,
            "varnames": items, "argcount": argcount, "kwonly": kwonly or 0, "posonly": posonly or 0,
            "varargs": bool(flags & 4), "varkw": bool(flags & 8), "execution": execution}

    def _places_of_counts(self, call):
        """Where argcount, kwonly and posonly are. Empty if that is not clear.

        GCC leaves out arguments that are the same in all calls. The code object of every module has no
        freevars and no parameters, so what is left out is 0. A count takes 4 bytes and freevars, a
        pointer, 8, so 4 bytes in the place of freevars are argcount. One count is argcount, but of two
        the second can be kwonly or posonly.
        """
        stored = self.flow.stored(call)
        if stored is None:
            return _PLACES[7:]
        first, *sizes = [stored.get(place) for place in _PLACES[6:]]
        places = _PLACES[7:]
        if first == "dword":
            places, sizes = _PLACES[6:], [first, *sizes]
        number = len(sizes) - sizes.count(None)
        return places[:number] if first and number in (1, 3) and sizes[:number] == ["dword"] * number else ()

    # Results

    def _judge(self, entry, pythons):
        first = pythons[0]
        lines = [item.signature for item in pythons]
        module = identifier(first.module) or "shared"
        if len({(item.module, item.qualname, item.line, item.kind) for item in pythons}) > 1:
            where = sorted({item.module for item in pythons})
            note = f"{', '.join(where)}, SHARED: {len(pythons)} functions have the same code here, so no name is right"
            return FunctionName(entry, "SHARED", first.module, (), "", comment_text(lines, note), first.kind)
        if first.agrees is False:
            note = f"{first.module}, no name used: the code object says {first.code_name}"
            return FunctionName(entry, "CONTRADICTION", first.module, (), "", comment_text(lines, note), first.kind)
        certainty = "CONFIRMED" if self.certain and first.agrees and not self.unclear[entry] else "LIKELY"
        body = "" if first.kind == "function" else "__" + first.kind
        what = "function" if not body else f"body of {'an' if first.kind[0] == 'a' else 'a'} {first.kind.replace('_', ' ')}"
        line = f"line {first.line}, " if first.line else ""
        *outer, _ = first.qualname.split(".")
        path = tuple(identifier(part) for part in outer if part != "<locals>")
        return FunctionName(entry, certainty, first.module, path, identifier(first.name) + body,
                            comment_text(lines, f"{first.module}, {what}, {line}name {certainty}"), first.kind,
                            self.unrecognized.get(entry))

    def _find_homes(self):
        """The function that loads the constants of a module is its start function."""
        self.starts = defaultdict(set)
        for raw, calls in self.loader.calls.items():
            if raw in (b"", b".bytecode"):
                continue
            for call in calls:
                start = self._function_start(call) or self._unrecognized_start(raw, call)
                if start is not None:
                    self.starts[start].add(raw)
        self.homes = {start: next(iter(names)).decode("utf-8", "replace")
                      for start, names in self.starts.items() if len(names) == 1}

    def _unrecognized_start(self, raw, call):
        """The start of the code around a call that loads constants, if Ghidra made no function there.

        Often only the table of modules points to these functions. It must list code under the name
        that the call uses, and that code must lead to the call.
        """
        for text in self.loader.strings[raw]:
            for _, _, target in self._table_words(text):
                entry = self.flow.address(target) if target else None
                found_before = entry in self.unrecognized  # for another module; its entry of the table is near
                if entry and self._is_unrecognized(entry):
                    if self.unrecognized[entry].contains(call.getAddress()):
                        self.flow.add_function(entry, self.unrecognized[entry])
                        return entry
                    if not found_before:
                        del self.unrecognized[entry]
        return None

    def _module_starts(self):
        """Named if the program's table of modules lists the same function under the same name."""
        for place, names in self.starts.items():
            # The start function loads the constants itself, or calls a small function for it.
            starts = {place.getOffset(): place}
            for reference in self.references.getReferencesTo(place):
                call = self.listing.getInstructionAt(reference.getFromAddress())
                caller = self._function_start(call) if call is not None and reference.getReferenceType().isCall() else None
                if caller is not None:
                    starts[caller.getOffset()] = caller
            listed = {found for raw in names for text in self.loader.strings[raw]
                      if (found := self._entry_points_to(text, starts)) is not None}
            module = self.homes.get(place)
            if module and len(listed) == 1:
                start = starts[next(iter(listed))]
                certainty = "CONFIRMED" if self.certain else "LIKELY"
                if start in self.unrecognized and not self.certain:
                    continue
                text = comment_text([f"module {module}", ": ".join(classify(module, True))],
                                    f"{module}, module start, name {certainty}")
                yield FunctionName(start, certainty, module, (), "module_start", text, "module",
                                   self.unrecognized.get(start))

    def _entry_points_to(self, text, starts):
        """The one of the functions to which a table entry points that begins with a pointer to the text."""
        for place, word, target in self._table_words(text):
            if target in starts:
                self.entries.setdefault(word, place)
                return target
        return None

    def _table_words(self, text):
        """(entry, number, value) of the words after every pointer to the text."""
        for reference in self.references.getReferencesTo(text):
            place = reference.getFromAddress()
            if self.listing.getInstructionAt(place) is None:
                for word in range(1, _ENTRY_WORDS):
                    yield place, word, self._word(place, word)

    def bytecode_modules(self):
        """Slot index of a module that is stored as bytecode -> its name.

        The table of modules lists them with the index and the size of their code, but without a
        start function. A name is only used if the size is the one of the constant with this index.
        """
        sizes = next(([constant["value"].get("size") for constant in block["constants"]] for block in self.blocks
                      if block["name"] == ".bytecode"), [])
        names = {}
        for word, place in self.entries.items():
            if word not in _TABLES:
                continue
            stride, stored = _TABLES[word]
            for direction in (stride, -stride):
                entry = place
                for _ in range(_MAX_MODULES):
                    self.monitor.checkCancelled()
                    entry = self._moved(entry, direction)
                    pointer = entry and self._word(entry, 0)
                    text = self.flow.address(pointer) if pointer else None
                    name = self.loader.string_at(text) if text else None
                    if not name:
                        break
                    numbers = self._word(entry, stored)
                    if self._word(entry, word) != 0 or numbers is None:
                        continue
                    index, size = numbers & 2**32 - 1, numbers >> 32
                    if index < len(sizes) and sizes[index] == size:
                        names.setdefault(index, name.decode("utf-8", "replace"))
        return names

    @staticmethod
    def _moved(place, distance):
        try:
            return place.add(distance)
        except jpype.JException:  # past the end of the address space
            return None

    def _word(self, place, number):
        try:
            return self.memory.getLong(place.add(_POINTER * number)) & 2**64 - 1
        except jpype.JException:
            return None
