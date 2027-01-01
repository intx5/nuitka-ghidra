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
from ghidra.program.model.address import AddressSet

from .modules import classify
from .text import comment_text, identifier, signature

_FLAGS = {0x20: "generator", 0x80: "coroutine", 0x200: "async_generator"}
_POINTER = 8
_MAX_PADDING = 16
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


@dataclass(frozen=True)
class FilledObject:
    """An object that gets the address of a function and a code object without a call."""

    entry: object
    offset: int  # of the address
    code: tuple  # module, code object
    agrees: object  # as in Python
    pointers: dict  # offset -> address, for all addresses of code in the object


class FunctionFinder:
    def __init__(self, program, flow, loader, result, tables, monitor):
        self.program, self.flow, self.loader, self.monitor = program, flow, loader, monitor
        self.places = flow.places
        self.listing, self.references = program.getListing(), program.getReferenceManager()
        self.functions, self.memory = program.getFunctionManager(), program.getMemory()
        self.blocks = result["blocks"]
        self.slots = {tables[number].getOffset() + _POINTER * constant["index"]: (block["name"], constant["value"])
                      for number, block in enumerate(self.blocks) if number in tables for constant in block["constants"]}
        self.codes, self.homes = {}, {}
        self.code_places = list(self.places[:4])  # arguments that can be the constant that a function completes
        self.entries = {}  # word of the start function -> an entry of the table of modules
        self.created = defaultdict(list)  # function address -> Python
        self.unclear = defaultdict(int)  # function address -> other uses of the address
        self.objects = {}  # where the address of a function is used -> FilledObject
        self.clear = {}  # those of them that tell a name
        self.without_shape, self.looked_at = {}, {}  # other uses -> function, and -> start of the code around when they were read
        self.without_code = []
        self.used = {}  # function of Ghidra -> where the program sees its start, if Ghidra starts it in padding
        self.shown = {}  # the other way around
        self.unrecognized = {}  # function address -> its code, if Ghidra has no function there
        self.taken = AddressSet()  # all of this code
        self.not_understood = 0  # calls of the creating functions

    def find(self, certain):
        """Names for all functions, in the order of their addresses.

        Without `certain`, no name is more than LIKELY, however well it is confirmed.
        """
        self.certain = certain
        for function in self.functions.getFunctions(True):
            self.monitor.checkCancelled()
            self._skip_padding(function.getEntryPoint())
        self._find_homes()
        # Other functions can get a function and a text, too. Only the creating ones get a
        # code object that confirms the name.
        creators, unknown = defaultdict(set), []
        for function in self.functions.getFunctions(True):
            self.monitor.checkCancelled()
            entry = function.getEntryPoint()
            for call, shape, use in self._uses(entry):
                if not shape:
                    unknown.append((entry, use))
                elif self._agrees(call, shape):
                    creators[self.loader.target(call)].add(shape)
        self._follow(creators)
        others = defaultdict(set)
        for entry, use in unknown:
            others[entry].add(self.flow.start(use))
            self.unclear[entry] += use not in self.clear
        self._read_specialized(others)
        self._add_objects(None)
        self._drop_doubtful()
        found = [self._judge(entry, pythons) for entry, pythons in self.created.items()]
        found += self._module_starts()
        found.sort(key=lambda item: item.address)
        return found

    def _follow(self, creators):
        """Read the calls of the creating functions, and go on with what they show.

        Ghidra may have recognized none of the Python functions, so code that belongs to no function can
        show more creating functions. Inside code that only counts as a function after it was found, more
        calls can be understood.
        """
        outside, before = self._code_outside(), None
        while True:
            for entry in outside:
                for call, shape, _ in self._uses(entry):
                    if shape and self._agrees(call, shape):
                        creators[self.loader.target(call)].add(shape)
            new = {entry: self.unrecognized[entry] for entry, pythons in self.created.items()
                   if entry in self.unrecognized and not self.flow.has_function(entry) and any(p.agrees for p in pythons)}
            if new:
                self.flow.add_functions(new)
            state = {creator: len(shapes) for creator, shapes in creators.items()}
            if not new and state == before:
                return
            before = state
            self.created.clear()
            self.without_code, self.not_understood, self.codes = [], 0, {}
            for creator, shapes in creators.items():
                for reference in self.references.getReferencesTo(creator):
                    self.monitor.checkCancelled()
                    call = self.listing.getInstructionAt(reference.getFromAddress())
                    if call is not None and reference.getReferenceType().isFlow():
                        self._read(call, next(iter(shapes)) if len(shapes) == 1 else None)
            self._read_objects()

    def _code_outside(self):
        """Addresses of code outside of all functions that the program uses."""
        outside = AddressSet()
        for block in self.memory.getBlocks():
            if block.isExecute() and not block.isOverlay():
                outside.add(block.getStart(), block.getEnd())
        for function in self.functions.getFunctions(True):
            self.monitor.checkCancelled()
            outside.delete(function.getBody())
        return [place for place in self.references.getReferenceDestinationIterator(outside, True)
                if self.listing.getInstructionAt(place) is not None]

    def _skip_padding(self, entry):
        """After a call that does not come back, Ghidra goes on into the padding before the next function.

        That function then starts at the padding, but the program uses the address after it. A function can
        also have a NOP as its real first instruction. Then the program uses that address.
        """
        instruction = self.listing.getInstructionAt(entry)
        if instruction is None or str(instruction.getMnemonicString()).lower() != "nop" or any(
                not reference.getReferenceType().isFlow() for reference in self.references.getReferencesTo(entry)):
            return
        for _ in range(_MAX_PADDING):
            if instruction is None or str(instruction.getMnemonicString()).lower() != "nop":
                break
            following = instruction.getFallThrough()
            instruction = self.listing.getInstructionAt(following) if following else None
        if instruction is not None and instruction.getAddress() != entry:
            self.used[entry] = instruction.getAddress()
            self.shown[instruction.getAddress()] = entry

    # The calls

    def _uses(self, entry):
        """(call, shape, address of the use) for all code that takes the address of a function.

        Without a call, the first two are false. The shape is empty if the call does not create a function.
        """
        entry = self.used.get(entry, entry)
        for reference in self.references.getReferencesTo(entry):
            if reference.getReferenceType().isFlow():
                continue
            use = reference.getFromAddress()
            call = self._creating_call(use)
            if call is not None:
                shape = call and self._shape(call, entry.getOffset())
                if not shape:
                    self.without_shape[use] = entry
                yield call, shape, use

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
            if self.flow.argument(call, self.places[position]) == ("num", entry):
                for distance in (1, 2):
                    if self._text(self.flow.argument(call, self.places[position + distance])) is not None:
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
        code = self.flow.argument(call, self.places[position])
        entry = self.flow.address(code[1]) if code and code[0] == "num" and code[1] else None
        entry = self.shown.get(entry, entry)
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
            if self.functions.getFunctionsOverlapping(body).hasNext() or self.taken.intersects(body):
                return False
            self.unrecognized[entry] = body
            self.taken.add(body)
        return True

    def _drop_doubtful(self):
        """A function is only created if its name is beyond doubt."""
        for entry in self.unrecognized:
            pythons = self.created.pop(entry, [])
            self.unclear[entry] = sum(not shape and use not in self.clear for _, shape, use in self._uses(entry))
            if pythons and self._judge(entry, pythons).certainty == "CONFIRMED":
                self.created[entry] = pythons
            else:
                self.not_understood += len(pythons)

    # Objects that are filled without a call

    def _find_object(self, use, entry):
        """Nuitka's creating function writes the address of the code, the names and the code object into a new object.

        If the compiler puts the creating function into its caller, no call gets these values. They still meet
        in one object. As in a call, the code object and the name confirm each other. The other name can be unknown,
        because the creating function looks whether it is NULL. If no name is known, the code object is all there is.
        """
        offset, fields = self.flow.object_fields(self.listing.getInstructionAt(use), entry.getOffset()) or (0, {})
        values = set(fields.values())
        codes = [code for code in map(self._code, values) if code]
        if len(codes) != 1:
            return
        texts = {text for text in map(self._text, values) if text is not None}
        name, qualname = codes[0][1]["name"], codes[0][1]["qualname"]
        agrees = name in texts and (qualname in texts or None in values) if texts else None
        pointers = {place: value[1] for place, value in fields.items()
                    if value and value[0] == "num" and self._is_code(value[1])}
        self.objects[use] = FilledObject(self.shown.get(entry, entry), offset, codes[0], agrees, pointers)

    def _is_code(self, offset):
        address = self.flow.address(offset)
        block = self.memory.getBlock(address) if address else None
        return block is not None and block.isExecute()

    def _read_objects(self):
        """A function and the body of a generator have different objects, with the address in another place.

        The code object is the same. So an offset belongs to functions if one of them is no generator, and to
        bodies if the function is known already, or if it is a generator expression, which has no function.
        All objects also get the address of a helper. Its offset has the same address for different functions.
        """
        for use, entry in self.without_shape.items():
            start = self.flow.start(use)
            if self.looked_at.get(use, self) != start:  # more is known inside of a function
                self.looked_at[use] = start
                self._find_object(use, entry)

        def key(code):
            return code[0], code[1]["qualname"], code[1]["line"]
        users = defaultdict(set)
        for item in self.objects.values():
            for place, value in item.pointers.items():
                users[place, value].add(key(item.code))
        helpers = {place for (place, _), codes in users.items() if len(codes) > 1}
        # If it is not clear which address is the helper, the object says nothing.
        self.clear = {use: item for use, item in self.objects.items()
                      if item.agrees is not False and set(item.pointers) - helpers == {item.offset}}
        plain = {item.offset for item in self.clear.values() if item.code[1]["execution"] == "normal"}
        functions = {(python.module, python.qualname, python.line): entry for entry, pythons in self.created.items()
                     for python in pythons if python.kind == "function"}
        functions |= {key(item.code): item.entry for item in self.clear.values() if item.offset in plain}
        bodies = {item.offset for item in self.clear.values() if item.offset not in plain and (
            item.code[1]["name"] == "<genexpr>" or functions.get(key(item.code), item.entry) != item.entry)}
        self.clear = {use: item for use, item in self.clear.items() if item.offset in plain | bodies}
        self.bodies = bodies
        self._add_objects(True)

    def _add_objects(self, agrees):
        """Without a name that agrees, an object only counts if nothing else tells the name."""
        known = () if agrees else set(self.created)
        for item in self.clear.values():
            if item.agrees == agrees and item.entry not in known and (
                    self.functions.getFunctionAt(item.entry) or self._is_unrecognized(item.entry)):
                module, value = item.code
                python = Python(module, value["name"], value["qualname"], value["line"],
                                value["execution"] if item.offset in self.bodies else "function",
                                signature(value["qualname"], value), agrees, value["qualname"])
                if python not in self.created[item.entry]:
                    self.created[item.entry].append(python)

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
            if (entry in self.created or not self._is_code(entry.getOffset())
                    or len(places) != 1 or place is None or len(inside[place]) != 1):
                continue
            if place in known:
                if any(item.entry == entry for item in self.objects.values()):
                    continue  # the object tells more
                code = self._codes_inside(place)
                if code and code[1]["execution"] != "normal":
                    self.created[entry].append(self._from_code(*code))
                continue
            references = list(self.references.getReferencesTo(self.used.get(place, place)))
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
        values = [self.flow.argument(call, self.places[position + n]) for n in range(3)]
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
            for place in self.code_places:
                if found := self._constant(self.flow.argument(call, place), "code"):
                    # It is the same place in all calls. To see that it is not in another one can take long.
                    self.code_places.remove(place)
                    self.code_places.insert(0, place)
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
        source = self.flow.written_by(store, address) if store is not None else None
        value = self.flow.before(store, source) if source else None
        if not value or value[0] != "call":
            return None
        call = self.listing.getInstructionAt(self.flow.address(value[1]))
        # makeCodeObject(filename, line, flags, name, qualname, varnames, freevars, argcount, kwonly, posonly)
        name = self._constant(self.flow.argument(call, self.places[3]), "str")
        if name is None:  # most variables hold something else; the arguments on the stack take longer to find
            return None
        places = self._places_of_counts(call)
        line, flags, qualname, varnames, *counts = [
            self.flow.argument(call, place) for place in (*self.places[1:3], *self.places[4:6], *places)]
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
        the second can be kwonly or posonly. PUSH always writes 8 bytes. Then it is only clear if nothing
        is left out, or all but one: this is argcount, or freevars if no function has a parameter.
        """
        stored = self.flow.stored(call)
        if stored is None:
            return self.places[7:] if self.flow.writes_all else ()
        first, *sizes = [stored.get(place) for place in self.places[6:]]
        places = self.places[7:]
        if first == "push":
            return {("push",) * 3: places, (None,) * 3: self.places[6:7]}.get(tuple(sizes), ())
        if first == "dword":
            places, sizes = self.places[6:], [first, *sizes]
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
                        self.flow.add_functions({entry: self.unrecognized[entry]})
                        return entry
                    if not found_before:
                        self.taken.delete(self.unrecognized.pop(entry))
        return None

    def _module_starts(self):
        """Named if the program's table of modules lists the same function under the same name."""
        found = defaultdict(set)  # start function -> modules
        for place, names in self.starts.items():
            # The start function loads the constants itself, or calls a small function for it.
            starts = {place.getOffset(): place, self.used.get(place, place).getOffset(): place}
            for reference in self.references.getReferencesTo(self.used.get(place, place)):
                call = self.listing.getInstructionAt(reference.getFromAddress())
                caller = self._function_start(call) if call is not None and reference.getReferenceType().isCall() else None
                if caller is not None:
                    starts[caller.getOffset()] = starts[self.used.get(caller, caller).getOffset()] = caller
            listed = {target for raw in names for text in self.loader.strings[raw]
                      if (target := self._entry_points_to(text, starts)) is not None}
            module = self.homes.get(place)
            if module and len(listed) == 1:
                found[starts[next(iter(listed))]].add(module)
        certainty = "CONFIRMED" if self.certain else "LIKELY"
        for start, modules in found.items():
            if len(modules) == 1 and (self.certain or start not in self.unrecognized):
                module = next(iter(modules))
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
        """(entry, number, value) of the words that can be the start function, for every pointer to the text."""
        for reference in self.references.getReferencesTo(text):
            place = reference.getFromAddress()
            if self.listing.getInstructionAt(place) is None:
                for word in _TABLES:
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
