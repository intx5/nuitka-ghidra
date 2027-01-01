"""The constants of ELF and Mach-O programs, on small files built here."""

import struct
import subprocess
import sys

import pytest

from makeelf import ARM, ARM64, CPU_ARM64, CPU_X86_64, X86_64, make_elf, make_macho, make_universal
from makepe import block, make_pe, with_header
from nuitka_constants import analyze

BYTECODE = block(".bytecode", 1, b"X\x03abc")
CHAIN_28 = BYTECODE + block("", 2, b"nD\x01l\x01l\x02") + block("__main__", 2, b"aurl\0l\x05")
CHAIN_44 = BYTECODE + block("", 2, b"nD\x00l\x01l\x02") + block("__main__", 2, b"aurl\0l\x05")
STRINGS = b"\0.bytecode\0__main__\0"


def padded(chain, strings=STRINGS):
    return b"\xff" * 16 + chain + bytes(-len(chain) % 8) + struct.pack("<Q", 0x2000) + strings


def codes(result):
    return {issue["code"] for issue in result["issues"]}


def certainty(result):
    return tuple(result["version"][key] for key in ("layout", "structure", "integrity"))


PROGRAMS = [
    (lambda data, **more: make_elf(rodata=data, **more), "ELF", "x86-64", ".rodata"),
    (lambda data, **more: make_elf(rodata=data, machine=ARM64, **more), "ELF", "ARM64", ".rodata"),
    (lambda data, **more: make_macho(const=data, cpu=CPU_X86_64, **more), "Mach-O", "x86-64", "__TEXT,__const"),
    (lambda data, **more: make_macho(const=data, cpu=CPU_ARM64, **more), "Mach-O", "ARM64", "__TEXT,__const"),
]


@pytest.mark.parametrize("build, kind, machine, section", PROGRAMS)
def test_blocks_without_header(build, kind, machine, section):
    data = build(padded(CHAIN_44))
    result = analyze(data)
    assert result["status"] == "OK" and result["issues"] == []
    assert certainty(result) == ("4.4", "LIKELY", "UNCHECKED")
    assert (result["file"]["format"], result["file"]["machine"]) == (kind, machine)
    blob = result["blob"]
    assert blob["section"] == section and blob["file_offset"] == data.index(CHAIN_44) and blob["size"] == len(CHAIN_44)
    assert blob["rva"] == 0x2010


@pytest.mark.parametrize("build, kind, machine, section", PROGRAMS)
def test_blocks_with_checksum_in_front(build, kind, machine, section):
    """Outside Windows, 2.8 has no resource, but keeps the header before the blocks."""
    data = build(padded(with_header(CHAIN_28)))
    result = analyze(data)
    assert result["status"] == "OK" and result["issues"] == []
    assert certainty(result) == ("2.8", "CONFIRMED", "CHECKED")
    blob = result["blob"]
    assert blob["file_offset"] == data.index(CHAIN_28) - 8 and blob["size"] == len(CHAIN_28) + 8
    constant = result["blocks"][2]["constants"][0]
    at = blob["file_offset"] + constant["offset"]
    assert data[at:at + 5] == b"aurl\0"


def test_wrong_checksum_in_front_is_reported():
    data = bytearray(make_elf(rodata=padded(with_header(CHAIN_28))))
    data[data.index(b"aurl\0") + 1] ^= 1
    result = analyze(bytes(data))
    assert result["status"] == "PARTIAL" and "crc_mismatch" in codes(result)
    assert certainty(result) == ("2.8", "LIKELY", "UNCHECKED")
    assert len(result["blocks"]) == 3


def test_own_segment_of_a_mac_program():
    data = make_macho(const=STRINGS, more=[(b"constants", with_header(CHAIN_28))])
    result = analyze(data)
    assert result["status"] == "OK" and result["blob"]["section"] == "constants,constants"


@pytest.mark.parametrize("build", [PROGRAMS[0][0], PROGRAMS[3][0], lambda data: make_pe(rdata=data)])
def test_file_that_ends_in_the_head_of_the_last_block(build):
    """What is left of that block looks like other data, so only the headers of the file show the loss."""
    data = build(padded(CHAIN_28 + block("last_module", 1, b"l\x07"), b""))
    result = analyze(data[:data.index(b"last_module") + 6])
    assert result["status"] == "PARTIAL" and "truncated" in codes(result)
    assert result["version"]["structure"] == "LIKELY"


def test_program_that_is_loaded_at_a_fixed_address():
    result = analyze(make_elf(rodata=padded(CHAIN_44), base=0x400000))
    assert result["blob"]["va"] == hex(0x402010) and result["blob"]["rva"] == 0x2010


def test_elf_without_section_headers():
    result = analyze(make_elf(rodata=padded(CHAIN_44), sections=False))
    assert result["status"] == "OK" and result["blob"]["section"] == "" and result["blob"]["rva"] == 0x2010


def test_module_name_that_is_the_end_of_another_text():
    """Linkers for ELF store a text only once if another one ends with it."""
    strings = b"\0not.bytecode\0run__main__\0"
    assert analyze(make_elf(rodata=padded(CHAIN_44, strings)))["status"] == "OK"
    result = analyze(make_pe(rdata=padded(CHAIN_44, strings)))
    assert result["status"] == "PARTIAL" and "name_not_in_program" in codes(result)


def test_module_name_in_the_middle_of_a_text_is_not_enough():
    result = analyze(make_elf(rodata=padded(CHAIN_44, b"\0.bytecode\0__main__s\0")))
    assert "name_not_in_program" in codes(result)


def test_32_bit_arm_is_unsupported():
    result = analyze(make_elf(rodata=padded(CHAIN_44), machine=ARM))
    assert result["status"] == "UNSUPPORTED" and result["blocks"] == []
    assert analyze(make_elf(machine=ARM))["status"] == "NOT_NUITKA"


def test_windows_on_arm_is_unsupported():
    assert analyze(make_pe(rdata=padded(CHAIN_44), machine=0xAA64))["status"] == "UNSUPPORTED"


def test_universal_program_says_what_to_do():
    part = make_macho(const=padded(CHAIN_44))
    result = analyze(make_universal((CPU_ARM64, part), (CPU_X86_64, part)))
    assert result["status"] == "UNKNOWN_FORMAT" and "lipo" in result["message"]


@pytest.mark.parametrize("program", [make_elf(), make_elf(sections=False), make_macho(), make_macho(bss=0x100)])
def test_other_programs_are_not_nuitka(program):
    assert analyze(program)["status"] == "NOT_NUITKA"


@pytest.mark.parametrize("data", [
    b"", b"\x7fELF", b"\x7fELF" + b"\xff" * 300, b"\x7fELF\x02\x02\x01" + bytes(100), b"\xcf\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe" + b"\xff" * 300, b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(100), b"\xce\xfa\xed\xfe" + bytes(100)])
def test_unknown_format(data):
    result = analyze(data)
    assert result["status"] == "UNKNOWN_FORMAT" and result["file"]["format"] is None


@pytest.mark.parametrize("program", [make_elf(rodata=padded(with_header(CHAIN_28))), make_macho(const=padded(CHAIN_44)),
                                     make_elf(rodata=padded(CHAIN_44), machine=ARM64, sections=False)])
def test_damaged_headers_never_crash(program):
    """Every byte of the headers set to the extremes, and every length of a short file."""
    for at in range(0x400):
        for value in (0, 0x7F, 0xFF):
            analyze(program[:at] + bytes([value]) + program[at + 1:])
        analyze(program[:at])


@pytest.mark.parametrize("build, helps", [(make_pe, True), (make_elf, False), (make_macho, False)])
def test_onefile_programs_can_only_be_extracted_for_windows(build, helps):
    from nuitka_constants.analysis import _ONEFILE_MARKER
    result = analyze(build() + _ONEFILE_MARKER.encode())
    assert result["status"] == "ONEFILE"
    assert ("python -m nuitka_constants.onefile" in result["message"]) is helps


def test_command_line_on_elf(tmp_path):
    path = tmp_path / "x.bin"
    path.write_bytes(make_elf(rodata=padded(CHAIN_44)))
    import nuitka_constants
    folder = str(next(iter(nuitka_constants.__path__)) + "/..")
    done = subprocess.run([sys.executable, "-m", "nuitka_constants", str(path)], capture_output=True, text=True, cwd=folder)
    assert done.returncode == 0 and '"ELF"' in done.stdout
