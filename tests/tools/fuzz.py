"""Damage programs in many ways and look for crashes, hangs and silent errors.

python tests/tools/fuzz.py CASES FIRST_SEED PROGRAM...

Outcomes: "reported" (status is not OK), "same" (nothing that matters was hit) and
"changed" (status OK, and the values are exactly what the damaged file holds, but the
file holds other values than before). Without a checksum nobody can see the last kind.
Everything else is an error: an exception, a slow case, a value that does not fit the
bytes, constants that are lost without a word, any change despite a checksum.
"""

import json
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "tests" / "tools")]

from nuitka_constants import analyze, to_json  # noqa: E402
from rebuild import Mismatch, check  # noqa: E402

SLOW = 10.0


def damage(data, result, rng):
    """One damaged copy and what was done. Most hits go to the blocks of the program."""
    start = result["blob"]["file_offset"]
    end = start + result["blob"]["size"]
    blocks = [b for b in result["blocks"] if b["name"] != ".bytecode"] or result["blocks"]
    block = rng.choice(blocks)
    first = start + block["offset"]
    last = first + len(block["name"].encode()) + 5 + block["size"]
    place = rng.choice([(first, last)] * 6 + [(first, min(first + len(block["name"]) + 9, last))] * 3
                       + [(start, min(start + 24, end)), (max(end - 8, start), end), (0, 1024), (0, len(data))])
    at = rng.randrange(*place)
    kind = rng.choice(["flip", "flip", "byte", "byte", "bytes", "zero", "ones", "delete", "insert", "copy", "cut"])
    out = bytearray(data)
    size = rng.randint(1, 16)
    if kind == "flip":
        out[at] ^= 1 << rng.randrange(8)
    elif kind == "byte":
        out[at] = rng.randrange(256)
    elif kind == "bytes":
        out[at:at + size] = rng.randbytes(min(size, len(out) - at))
    elif kind in ("zero", "ones"):
        out[at:at + size] = (b"\0" if kind == "zero" else b"\xff") * min(size, len(out) - at)
    elif kind == "delete":
        del out[at:at + size]
    elif kind == "insert":
        out[at:at] = rng.randbytes(size)
    elif kind == "copy":
        source = rng.randrange(*place)
        chunk = bytes(out[source:source + size])
        out[at:at + len(chunk)] = chunk
    else:
        del out[at:]
    return bytes(out), kind, at


def values(result):
    return [(b["name"], [(c["tag"], {k: v for k, v in c["value"].items() if k != "data_offset"})
                         for c in b["constants"]]) for b in result["blocks"]]


def judge(data, original, damaged):
    before = time.monotonic()
    result = analyze(damaged)
    text = to_json(result)
    if time.monotonic() - before > SLOW:
        return "SLOW"
    json.loads(text)
    if result["status"] in ("PARTIAL", "AMBIGUOUS", "OK") and result["version"]["layout"]:
        try:
            check(result, damaged)
        except Mismatch as error:
            return f"WRONG VALUE {error}"
    if result["status"] != "OK":
        return "reported"
    if values(result) == values(original):
        return "same"
    if result["version"]["confidence"] == "CONFIRMED":
        return "SILENT despite checksum"
    if result["totals"]["blocks"] < original["totals"]["blocks"]:
        return "SILENT loss of blocks"
    return "changed"


def run(job):
    path, seed, cases = job
    data = Path(path).read_bytes()
    original = analyze(data)
    assert original["status"] == "OK", path
    check(original, data)
    rng, counts, bad = random.Random(f"{seed}"), Counter(), []
    for case in range(cases):
        damaged, kind, at = damage(data, original, rng)
        try:
            outcome = judge(data, original, damaged)
        except Exception as error:  # any exception is a finding
            outcome = f"CRASH {type(error).__name__}"
        counts[outcome.split(" at ")[0]] += 1
        if outcome[0].isupper():
            bad.append((path, seed, case, kind, hex(at), outcome))
    return path, counts, bad


def main():
    cases, first, programs = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
    jobs = [(path, first + n, max(1, cases // 6)) for path in programs for n in range(6)]
    totals, bad = {}, []
    with ProcessPoolExecutor(6) as pool:
        for path, counts, found in pool.map(run, jobs):
            totals.setdefault(path, Counter()).update(counts)
            bad += found
    for path, counts in totals.items():
        print(f"{Path(path).parent.parent.name or path:42} {sum(counts.values())} cases  {dict(counts.most_common())}")
    for item in bad[:20]:
        print("  BAD", *item)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
