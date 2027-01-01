"""From a whole file to a verdict and JSON, on small PE files built here."""

import json
import struct
import subprocess
import sys

import pytest

import nuitka_constants
from makepe import block, make_pe, pe_28, pe_44, with_header
from nuitka_constants import Limits, analyze, analyze_file, to_json

BYTECODE = block(".bytecode", 1, b"X\x03abc")
OLD_DICT, NEW_DICT = b"D\x01l\x01l\x02", b"D\x00l\x01l\x02"
CHAIN_28 = BYTECODE + block("", 2, b"n" + OLD_DICT) + block("__main__", 2, b"aurl\0l\x05")
CHAIN_44 = BYTECODE + block("", 2, b"n" + NEW_DICT) + block("__main__", 2, b"aurl\0l\x05")


def codes(result):
    return {issue["code"] for issue in result["issues"]}


def evidence(result):
    return {item["check"]: item["passed"] for item in result["version"]["evidence"]}


def certainty(result):
    return tuple(result["version"][key] for key in ("layout", "structure", "integrity"))


def names(result):
    return [item["name"] for item in result["blocks"]]


def test_28_is_confirmed_by_its_checksum():
    data = pe_28(CHAIN_28)
    result = analyze(data)
    assert result["status"] == "OK" and result["issues"] == []
    assert certainty(result) == ("2.8", "CONFIRMED", "CHECKED")
    assert evidence(result)["crc32"] is True
    assert names(result) == [".bytecode", "", "__main__"]
    main = result["blocks"][2]
    assert (main["count"], main["decoded"], main["complete"]) == (2, 2, True)
    # Offsets count from the start of the blob, header included.
    constant = main["constants"][0]
    at = result["blob"]["file_offset"] + constant["offset"]
    assert data[at:at + 5] == b"aurl\0"
    blob = result["blocks"][0]["constants"][0]["value"]
    at = result["blob"]["file_offset"] + blob["data_offset"]
    assert data[at:at + 3] == b"abc"


def test_44_is_only_likely():
    data = pe_44(CHAIN_44)
    result = analyze(data)
    assert result["status"] == "OK" and result["issues"] == []
    assert certainty(result) == ("4.4", "LIKELY", "UNCHECKED")
    assert names(result) == [".bytecode", "", "__main__"]
    assert result["blob"]["section"] == ".rdata"
    assert result["blob"]["file_offset"] == data.index(b".bytecode\0")
    assert result["blob"]["rva"] == 0x2010 and result["blob"]["size"] == len(CHAIN_44)


def test_headerless_blob_with_old_dicts_is_read_with_the_old_layout():
    result = analyze(pe_44(CHAIN_28))
    assert (result["status"], result["version"]["layout"]) == ("OK", "2.8")
    assert certainty(result) == ("2.8", "LIKELY", "UNCHECKED")


def test_undecidable_layout_is_ambiguous_but_keeps_what_both_agree_on():
    result = analyze(pe_44(BYTECODE + block("__main__", 1, b"n")))
    assert result["status"] == "AMBIGUOUS" and result["version"]["layout"] is None
    assert result["blocks"][1]["constants"][0]["value"] == {"type": "none"}


def test_layouts_that_disagree_give_no_value():
    both = block("a", 1, NEW_DICT) + block("b", 1, OLD_DICT)
    result = analyze(pe_44(BYTECODE + both))
    assert result["status"] == "AMBIGUOUS"
    assert [b["constants"] for b in result["blocks"][1:]] == [[], []]
    assert "layouts_disagree" in codes(result)


def test_unknown_tag_stops_one_block_only():
    chain = BYTECODE + block("a", 3, b"n\x7fn") + block("b", 2, NEW_DICT + b"n")
    result = analyze(pe_44(chain))
    assert result["status"] == "PARTIAL"
    assert [b["complete"] for b in result["blocks"]] == [True, False, True]
    issue = next(i for i in result["issues"] if i["code"] == "unknown_tag")
    assert issue["module"] == "a"
    assert chain[issue["offset"]] == 0x7F
    assert result["blocks"][1]["decoded"] == 1


def test_wrong_block_size_stops_the_chain():
    broken = bytearray(block("b", 1, b"n"))
    broken[2] += 1
    chain = BYTECODE + block("a", 1, NEW_DICT) + bytes(broken) + block("c", 1, b"n")
    result = analyze(make_pe(rdata=chain + b"\0a\0b\0c\0" + b"\0.bytecode\0"))
    assert result["status"] == "PARTIAL"
    assert names(result)[:2] == [".bytecode", "a"]
    assert "c" not in names(result)
    assert codes(result) & {"blocks_after_end", "bad_block_size", "unclean_end"}


def test_wrong_checksum_is_reported_and_never_confirmed():
    data = bytearray(pe_28(CHAIN_28))
    data[data.index(b"aurl\0") + 1] ^= 1
    result = analyze(bytes(data))
    assert result["status"] == "PARTIAL"
    assert "crc_mismatch" in codes(result)
    assert certainty(result) == ("2.8", "LIKELY", "UNCHECKED")


def test_right_checksum_with_an_unknown_tag_is_checked_but_only_likely():
    result = analyze(pe_28(BYTECODE + block("a", 2, b"n\x7f")))
    assert result["status"] == "PARTIAL"
    assert certainty(result) == ("2.8", "LIKELY", "CHECKED")


def test_truncated_file():
    data = pe_28(CHAIN_28)
    result = analyze(data[: data.index(b"aurl\0") + 5])
    assert result["status"] == "PARTIAL"
    assert result["blocks"][-1]["constants"][0]["value"]["value"] == "url"


def test_block_name_that_the_program_never_uses_is_reported():
    data = pe_44(CHAIN_44)
    at = data.index(b"__main__\0")
    result = analyze(data[:at] + b"__nain__" + data[at + 8:])
    assert "name_not_in_program" in codes(result) and result["status"] == "PARTIAL"


def test_invalid_text_is_reported_and_decoding_goes_on():
    result = analyze(pe_44(BYTECODE + block("a", 3, b"u\xff\xfe\0n" + NEW_DICT)))
    assert result["status"] == "PARTIAL" and "invalid_text" in codes(result)
    assert result["blocks"][1]["complete"]


def test_two_blobs_are_ambiguous():
    data = pe_44(CHAIN_44, after=struct.pack("<Q", 0x14000A000) + BYTECODE + bytes(8))
    result = analyze(data)
    assert result["status"] == "AMBIGUOUS" and "several_blobs" in codes(result)


@pytest.mark.parametrize("machine", [0x8664, 0x14C, 0xAA64])
def test_other_programs_are_not_nuitka(machine):
    result = analyze(make_pe(rdata=b"hello\0", machine=machine))
    assert result["status"] == "NOT_NUITKA" and result["blocks"] == []


def test_unrelated_resource_with_the_same_number_is_not_nuitka():
    result = analyze(make_pe(resources=[(10, 3, b"some other data" * 9)]))
    assert result["status"] == "NOT_NUITKA"


@pytest.mark.parametrize("data", [b"", b"MZ", b"\x7fEL" + bytes(200), b"MZ" + b"\xff" * 300])
def test_not_a_pe(data):
    assert analyze(data)["status"] == "UNKNOWN_FORMAT"


@pytest.mark.parametrize(
    "data",
    [
        make_pe(resources=[(10, 27, b"KAX" + b"payload")]),
        make_pe(resources=[(10, 27, b"KAY" + b"payload")]),
        make_pe(rdata=b"\0NUITKA_ONEFILE_PARENT\0"),
        make_pe(rdata=b"\0\0" + "NUITKA_ONEFILE_PARENT\0".encode("utf-16-le")),
    ],
)
def test_onefile(data):
    result = analyze(data)
    assert result["status"] == "ONEFILE" and "extract" in result["message"].lower()


def test_nuitka_program_without_readable_blob():
    result = analyze(make_pe(rdata=b"\0nuitka_module_loader\0compiled_function\0"))
    assert result["status"] == "NUITKA_NO_CONSTANTS"


def test_other_machine_with_a_blob_is_unsupported():
    result = analyze(make_pe(rdata=CHAIN_44 + bytes(16), machine=0xAA64))
    assert result["status"] == "UNSUPPORTED"


def test_total_limit_covers_the_whole_file():
    chain = BYTECODE + b"".join(block(f"m{n}", 9, b"n" * 9) for n in range(9))
    result = analyze(pe_28(chain), limits=Limits(constants=30))
    assert result["status"] == "PARTIAL" and "limit" in codes(result)
    assert result["totals"]["decoded"] <= 30


def test_json_is_strict_and_versioned(tmp_path):
    chain = BYTECODE + block("m", 4, b"Z\x02Z\x04u\xed\xa0\x80\0d\xff")
    path = tmp_path / "x.exe"
    path.write_bytes(pe_28(chain))
    text = to_json(analyze_file(path))
    text.encode("ascii")

    def refuse(name):
        raise AssertionError(name)

    result = json.loads(text, parse_constant=refuse)
    assert result["schema_version"] == nuitka_constants.SCHEMA_VERSION == 3
    assert result["file"]["name"] == "x.exe" and str(tmp_path) not in text
    assert result["totals"] == {"blocks": 2, "declared": 5, "decoded": 5}


def test_search_for_lost_blocks_is_limited():
    data = pe_44(CHAIN_44, after=struct.pack("<Q", 0x14000A000) + b".x" * 2000)
    assert analyze(data)["status"] == "OK"
    result = analyze(data, limits=Limits(searches=1000))
    assert result["status"] == "PARTIAL" and "limit" in codes(result)


def test_file_size_limit(tmp_path):
    path = tmp_path / "x.exe"
    path.write_bytes(bytes(100))
    assert analyze_file(path, limits=Limits(file_size=50))["status"] == "TOO_LARGE"


def test_command_line(tmp_path):
    path = tmp_path / "x.exe"
    path.write_bytes(pe_28(CHAIN_28))
    run = [sys.executable, "-m", "nuitka_constants", str(path)]
    folder = str(next(iter(nuitka_constants.__path__)) + "/..")
    done = subprocess.run(run, capture_output=True, text=True, cwd=folder)
    assert done.returncode == 0 and json.loads(done.stdout)["status"] == "OK"
    path.write_bytes(make_pe())
    done = subprocess.run(run, capture_output=True, text=True, cwd=folder)
    assert done.returncode == 1 and json.loads(done.stdout)["status"] == "NOT_NUITKA"


def test_header_helper_matches_the_format():
    assert with_header(b"abc")[4:8] == b"\x03\0\0\0"


def test_zeroed_header_is_not_a_valid_checksum():
    """Found by fuzzing: the checksum of nothing is 0, and so is a wiped header."""
    data = pe_28(CHAIN_28)
    at = data.index(b".bytecode\0") - 8
    result = analyze(data[:at] + bytes(8) + data[at + 8:])
    assert result["status"] == "PARTIAL" and "crc_mismatch" in codes(result)
    assert len(result["blocks"]) == 3


def test_wiped_last_block_header_is_not_a_clean_end():
    """Found by fuzzing: zeros look like the padding after the last block."""
    names_used = b"".join(b"aname%d\0" % n for n in range(9))
    chain = BYTECODE + block("", 2, b"n" + NEW_DICT) + block("mod", 10, b"\x6e" + names_used)
    chain = block(".bytecode", 1, b"X\x05abcde") + chain[len(BYTECODE):]
    data = pe_44(chain)
    at = data.index(b"mod\0")
    assert analyze(data)["status"] == "OK"
    result = analyze(data[:at] + bytes(10) + data[at + 10:])
    assert result["status"] == "PARTIAL" and "constants_after_end" in codes(result)


def test_search_time_for_names_grows_with_the_file_only():
    """A run of bytes without any zero must not be searched again from every position."""
    import time
    from nuitka_constants.analysis import find_names
    start = time.monotonic()
    names = {b"mod", b"d", b"longer"}
    assert list(find_names(b"x" * 5_000_000, names, False)) == list(find_names(b"x" * 5_000_000, names, True)) == []
    data = b"mod\0" * 3 + b"xmod\0\0mod\0"
    assert list(find_names(data, {b"mod"}, False)) == [(b"mod", 0), (b"mod", 4), (b"mod", 8), (b"mod", 18)]
    assert list(find_names(data, {b"mod"}, True)) == [(b"mod", 0), (b"mod", 4), (b"mod", 8), (b"mod", 13), (b"mod", 18)]
    assert time.monotonic() - start < 2
