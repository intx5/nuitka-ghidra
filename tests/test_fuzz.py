"""A short, repeatable fuzz run. tests/tools/fuzz.py does the same on real builds."""

import glob
import random
import sysconfig

import pytest

import fuzz
from makeelf import ARM64, make_elf, make_macho
from makepe import block, pe_28, pe_44, with_header
from nuitka_constants import Limits, analyze
from nuitka_constants.decoder import decode_block
from rebuild import Mismatch, check
from test_formats import STRINGS, padded

BODY = (b"T\x03wxl\x05nauser_name\0uC:\\dir\0Z\x02f\x00\x00\x00\x00\x00\x00\xf8?g\x02\x01\x00S\x02l\x01l\x02"
        b"b\x03a\0bcraw\0L\x02T\x00pOint\0:nl\x01n")
FUNCTION = b"C\xc1\x01amethod\0\x33T\x02aself\0avalue\0\x02uOuter\0"


def program(layout, kind="PE"):
    old = layout == "2.8"
    pairs = b"D\x02l\x01l\x02wawb" if old else b"D\x01l\x01l\x02wawb"
    extra, count = (b"", 13) if old else (FUNCTION, 14)
    chain = block(".bytecode", 1, b"X\x03abc") + block("", 13, BODY + pairs)
    chain += block("package.module", count, pairs + extra + BODY) + block("__main__", count, BODY + extra + pairs)
    if kind == "PE":
        return (pe_28 if old else pe_44)(chain)
    stored = padded(with_header(chain) if old else chain, STRINGS + b"package.module\0")
    return make_elf(rodata=stored, machine=ARM64) if kind == "ELF" else make_macho(const=stored)


@pytest.mark.parametrize("layout", ["2.8", "4.4"])
@pytest.mark.parametrize("kind", ["PE", "ELF", "Mach-O"])
def test_damaged_programs(layout, kind):
    data = program(layout, kind)
    original = analyze(data)
    assert original["status"] == "OK", original["issues"]
    check(original, data)
    rng = random.Random(1)
    bad = []
    for case in range(4000):
        damaged, kind, at = fuzz.damage(data, original, rng)
        outcome = fuzz.judge(data, original, damaged)
        if outcome[0].isupper():
            bad.append((case, kind, at, outcome))
    assert bad == []


@pytest.mark.parametrize("kind", ["PE", "ELF", "Mach-O"])
def test_every_truncation(kind):
    for layout in ("2.8", "4.4"):
        data = program(layout, kind)
        original = analyze(data)
        assert original["status"] == "OK"
        end = original["blob"]["file_offset"] + original["blob"]["size"]
        for size in range(end):
            assert analyze(data[:size])["status"] != "OK", size


def test_random_bytes_never_escape():
    rng = random.Random(2)
    tags = b"ntFTLPSDNUlqgGfZjJswauvcbdB:;OEMQAHXCKWYp." + bytes(8)
    for _ in range(20000):
        raw = bytes(rng.choice(tags) if rng.random() < 0.7 else rng.randrange(256) for _ in range(rng.randint(0, 40)))
        for layout in ("2.8", "4.4"):
            decode_block(raw, 0, len(raw), rng.randint(0, 9), layout, Limits(depth=10))


def test_the_checker_notices_wrong_values():
    data = program("4.4")
    result = analyze(data)
    result["blocks"][1]["constants"][1]["value"]["value"] = "user_nam3"
    with pytest.raises(Mismatch):
        check(result, data)


FOREIGN = sorted(glob.glob("/usr/lib/wine/x86_64-windows/*.exe")
                 + glob.glob(sysconfig.get_path("purelib") + "/**/*.exe", recursive=True))


@pytest.mark.skipif(len(FOREIGN) < 5, reason="needs five real Windows programs, for example from Wine")
def test_real_programs_without_nuitka():
    assert {analyze(open(path, "rb").read())["status"] for path in FOREIGN} == {"NOT_NUITKA"}


def is_elf(path):
    try:
        with open(path, "rb") as file:
            return file.read(4) == b"\x7fELF"
    except OSError:
        return False


OTHER = [path for path in sorted(glob.glob("/usr/bin/*"))[::20] if is_elf(path)]


@pytest.mark.skipif(len(OTHER) < 5, reason="needs five real Linux programs")
def test_real_linux_programs_without_nuitka():
    assert {analyze(open(path, "rb").read())["status"] for path in OTHER} <= {"NOT_NUITKA", "UNSUPPORTED"}
