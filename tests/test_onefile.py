"""Unpacking onefile programs: small ones made here, and the two real builds in artifacts/."""

import os
import random
import stat
import struct
import sys
import zlib
from pathlib import Path

import pytest

from makepe import block, make_pe, pe_44
from nuitka_constants import analyze, analyze_file, onefile
from nuitka_constants.onefile import Limits, unpack

try:
    from compression.zstd import compress
except ImportError:
    try:
        from zstandard import ZstdCompressor
        compress = ZstdCompressor(level=3, write_content_size=False).compress
    except ImportError:
        compress = None

ROOT = Path(__file__).resolve().parent.parent
REAL = sorted((ROOT / "artifacts").glob("s*-onefile"))
PROGRAM = make_pe(rdata=b"the program")
FILES = [("main.dll", PROGRAM), ("python312.dll", b"MZ" + bytes(range(256)) * 9), ("empty.txt", b""),
         ("pkg\\data\\\u00fc \U0001f40d.txt", b"text")]
VERSIONS = ("2.8", "4.4")

needs_zstd = pytest.mark.skipif(compress is None, reason="needs compression.zstd or zstandard")
each_version = pytest.mark.parametrize("version", VERSIONS)
each_kind = pytest.mark.parametrize("checksums", (False, True), ids=("temporary", "cached"))
packing = pytest.mark.parametrize("packed", (False, pytest.param(True, marks=needs_zstd)), ids=("raw", "zstd"))


def text(name):
    return name.encode("utf-16-le", "surrogatepass") + b"\0\0"


def finish(payload):
    padded = payload + bytes(-len(payload) % 8)
    return padded + struct.pack("<Q", len(padded))


def crc(name, data, wrong):
    return struct.pack("<I", (zlib.crc32(data) or 1) ^ (name == wrong))


def payload_28(files, checksums=False, packed=False, after=b"", wrong=None):
    row = b""
    for name, data in files:
        row += text(name) + struct.pack("<Q", len(data))
        row += crc(name, data, wrong) * checksums + data
    row += b"\0\0" + after
    return finish(b"KAY" + compress(row) if packed else b"KAX" + row)


def payload_44(files, checksums=False, packed=False, after=b"", wrong=None):
    table = b""
    for number, (name, data) in enumerate(files, 1):
        table += struct.pack("<I", 4 * (number == len(files)))
        table += crc(name, data, wrong) * checksums + struct.pack("<Q", len(data)) + text(name)
    body = b"".join(data for _, data in files) + after
    body = compress(body) if packed else body
    return finish(struct.pack("<QQ", len(table), len(body)) + table + body)


def program(version, payload):
    if version == "2.8":
        return make_pe(rdata=b"\0NUITKA_ONEFILE_PARENT\0", resources=[(10, 27, payload)])
    return make_pe(rdata=b"\xff" * 16 + payload + b"\x5b\x3a\x40\1\0\0\0\0NUITKA_ONEFILE_PARENT\0")


def build(version, files=FILES, **options):
    return program(version, (payload_28 if version == "2.8" else payload_44)(files, **options))


def tree(folder):
    return {str(p.relative_to(folder)).replace(os.sep, "\\"): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def codes(result):
    return [issue["code"] for issue in result["issues"]]


def said(result):
    return " ".join(issue["message"] for issue in result["issues"])


@each_version
@each_kind
@packing
def test_all_files_are_extracted(tmp_path, version, checksums, packed):
    result = unpack(build(version, checksums=checksums, packed=packed), tmp_path / "out")
    assert (result["status"], result["issues"]) == ("OK", [])
    assert tree(tmp_path / "out") == dict(FILES)
    assert [(f["name"], f["size"], f["complete"]) for f in result["files"]] == [(n, len(d), True) for n, d in FILES]
    assert result["payload"]["layout"] == version and result["payload"]["compressed"] == packed
    assert result["integrity"] == ("CHECKED" if checksums else "UNCHECKED")


def test_payload_behind_the_sections(tmp_path):
    data = make_pe(rdata=b"\0NUITKA_ONEFILE_PARENT\0") + b"abc" + payload_44(FILES)
    assert unpack(data, tmp_path / "out")["status"] == "OK"
    assert tree(tmp_path / "out") == dict(FILES)


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX file modes")
def test_nothing_is_executable(tmp_path):
    unpack(build("4.4"), tmp_path / "out")
    files = [p for p in (tmp_path / "out").rglob("*") if p.is_file()]
    assert files and not any(p.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) for p in files)


UNSAFE = [
    "..\\evil", "a\\..\\..\\evil", "\\evil", "\\\\host\\share\\evil", "C:\\evil", "C:evil", "a\\C:\\evil",
    "/evil", "../evil", "a/../../evil", "a\\b/c", "a\\\\b", "a\\", ".", "a\\.\\b", "file.txt:stream",
    "file::$DATA", "NUL", "nul.txt", "a\\Con", "COM1.dll", "com\u00b9", "LPT9 .x", "CONIN$", "aux\\x", "dot.",
    "space ", "a.\\b", "... ", "new\nline", "bell\x07", "\x1b[31mred", "right\u202eleft", "que?", "st*r", "<",
    "pipe|", 'quo"te', "x.damaged", "a\\" * 40 + "deep", "\u00fc" * 200]


@each_version
@pytest.mark.parametrize("name", UNSAFE, ids=lambda name: ascii(name[:20]))
def test_unsafe_names_are_not_written(tmp_path, version, name):
    result = unpack(build(version, FILES[:1] + [(name, b"evil"), ("last.txt", b"end")]), tmp_path / "in" / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["unsafe_name"]
    assert tree(tmp_path) == {"in\\out\\main.dll": PROGRAM, "in\\out\\last.txt": b"end"}
    assert result["files"][1]["written"] is False


@each_version
@pytest.mark.parametrize("names", [
    ("a.txt", "a.txt"), ("a.txt", "A.TXT"), ("\u00e9", "e\u0301"), ("a", "a\\b"), ("a\\b", "A")], ids=ascii)
def test_duplicate_names_are_not_written(tmp_path, version, names):
    files = FILES[:1] + [(names[0], b"first"), (names[1], b"second")]
    result = unpack(build(version, files), tmp_path / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["unsafe_name"]
    assert tree(tmp_path / "out") == dict(files[:2])


def test_folders_that_differ_only_in_case_are_one(tmp_path):
    unpack(build("4.4", FILES[:1] + [("Lib\\a", b"1"), ("lib\\b", b"2")]), tmp_path / "out")
    assert tree(tmp_path / "out") == {"main.dll": PROGRAM, "Lib\\a": b"1", "Lib\\b": b"2"}


@each_version
def test_name_that_is_not_text_stops(tmp_path, version):
    result = unpack(build(version, FILES[:1] + [("bad\ud800", b"x"), ("last", b"y")]), tmp_path / "out")
    assert result["status"] == "PARTIAL" and tree(tmp_path / "out") == {"main.dll": PROGRAM}


def test_output_folder_must_be_new_or_empty(tmp_path):
    data = build("4.4")
    (tmp_path / "empty").mkdir()
    assert unpack(data, tmp_path / "empty")["status"] == "OK"
    assert unpack(data, tmp_path / "empty")["status"] == "FAILED"  # not empty any more
    (tmp_path / "file").write_bytes(b"mine")
    assert unpack(data, tmp_path / "file")["status"] == "FAILED"
    assert (tmp_path / "file").read_bytes() == b"mine"


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need rights on Windows")
def test_output_folder_must_not_be_a_link(tmp_path):
    (tmp_path / "real").mkdir()
    for target in ("real", "missing"):
        (tmp_path / "link").symlink_to(tmp_path / target)
        assert unpack(build("4.4"), tmp_path / "link")["status"] == "FAILED"
        (tmp_path / "link").unlink()
    assert tree(tmp_path) == {} and not (tmp_path / "missing").exists()


@each_version
@packing
def test_wrong_checksum_is_reported(tmp_path, version, packed):
    result = unpack(build(version, checksums=True, packed=packed, wrong="python312.dll"), tmp_path / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["crc_mismatch"] and result["integrity"] == "UNCHECKED"
    expected = dict(FILES)
    expected["python312.dll.damaged"] = expected.pop("python312.dll")
    assert tree(tmp_path / "out") == expected


@each_version
@each_kind
@packing
def test_every_cut_is_reported(tmp_path, version, checksums, packed):
    files = [("m", PROGRAM[:0x60] + b"\1" * 20), ("n", b"abcdef"), ("o", b"")]
    payload = (payload_28 if version == "2.8" else payload_44)(files, checksums=checksums, packed=packed)
    for size in range(len(payload)):
        out = tmp_path / str(size)
        cut = program(version, payload[:size]) if version == "2.8" else make_pe() + payload[:size]
        result = unpack(cut, out)
        assert result["status"] in ("PARTIAL", "FAILED", "NOT_ONEFILE"), size
        if out.exists():
            for name, data in tree(out).items():
                assert dict(files)[name.replace(".damaged", "")].startswith(data)
                assert name.endswith(".damaged") or dict(files)[name] == data


@each_version
def test_damaged_file_is_kept_and_marked(tmp_path, version):
    whole = (payload_28 if version == "2.8" else payload_44)(FILES[:2])
    result = unpack(program(version, whole[:whole.index(FILES[1][1]) + 100]), tmp_path / "out")
    assert result["status"] == "PARTIAL" and "extracted" in result["message"]
    kept = tree(tmp_path / "out")
    assert kept["main.dll"] == PROGRAM and FILES[1][1].startswith(kept["python312.dll.damaged"][:100])
    assert result["files"][1]["complete"] is False and result["issues"][0]["offset"] > 0


@each_version
@packing
def test_more_data_than_files_is_reported(tmp_path, version, packed):
    result = unpack(build(version, packed=packed, after=b"MORE" * 4), tmp_path / "out")
    if version == "4.4" and not packed:  # the sizes fit neither a raw nor a compressed payload
        assert result["status"] == "FAILED" and not (tmp_path / "out").exists()
    else:
        assert result["status"] == "PARTIAL" and codes(result) == ["extra_data"]
        assert tree(tmp_path / "out") == dict(FILES)


@each_version
def test_wrong_total_size_is_reported(tmp_path, version):
    payload = bytearray((payload_28 if version == "2.8" else payload_44)(FILES))
    payload[-8] ^= 1
    result = unpack(program(version, bytes(payload)), tmp_path / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["bad_total_size"]


def test_damaged_table_gives_the_files_before_it(tmp_path):
    payload = payload_44(FILES)
    at = payload.index(text("empty.txt")) - 12
    result = unpack(program("4.4", payload[:at] + b"\x80" + payload[at + 1:]), tmp_path / "out")
    assert result["status"] == "PARTIAL" and "bad_table" in codes(result)
    assert tree(tmp_path / "out") == dict(FILES[:2])


def test_links_are_not_followed_or_made(tmp_path):
    payload = payload_44(FILES)
    at = payload.index(text("empty.txt")) - 12
    link = struct.pack("<IQ", 2, 0) + text("link") + text("..\\..\\target")
    size = struct.pack("<Q", struct.unpack_from("<Q", payload)[0] + len(link))
    payload = size + payload[8:at] + link + payload[at:-8]
    size = 16 + sum(struct.unpack_from("<QQ", payload))
    result = unpack(program("4.4", finish(payload[:size])), tmp_path / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["bad_table"] and tree(tmp_path) == {
        "out\\main.dll": PROGRAM, "out\\python312.dll": FILES[1][1]}


@each_version
def test_unclear_layout_stops(tmp_path, version):
    """Without a table, only a real program as first file shows whether there are checksums."""
    result = unpack(build(version, [("a.txt", b"no program")]), tmp_path / "out")
    assert result["status"] == ("FAILED" if version == "2.8" else "OK")
    assert (tmp_path / "out").exists() == (version == "4.4")


def test_unknown_compression_stops(tmp_path):
    payload = payload_28(FILES).replace(b"KAX", b"KAY", 1)  # also what one stream per file looks like
    result = unpack(program("2.8", payload), tmp_path / "out")
    assert result["status"] == "FAILED" and "zstd" in said(result) and not (tmp_path / "out").exists()
    payload = payload_44(FILES)
    payload = payload[:8] + struct.pack("<Q", struct.unpack_from("<Q", payload, 8)[0] - 8) + payload[16:]
    assert unpack(program("4.4", payload), tmp_path / "out")["status"] == "FAILED"


def test_two_payloads_are_not_guessed(tmp_path):
    data = make_pe(rdata=payload_44(FILES) + bytes(16) + payload_44(FILES[:1]))
    result = unpack(data, tmp_path / "out")
    assert result["status"] == "FAILED" and "0x400" in said(result) and not (tmp_path / "out").exists()


@pytest.mark.parametrize("limits, code", [
    (Limits(files=2), "limit"), (Limits(unpacked_file=1000), "limit"), (Limits(unpacked=len(PROGRAM) + 10), "limit")])
@each_version
def test_limits(tmp_path, version, limits, code):
    result = unpack(build(version), tmp_path / "out", limits)
    assert result["status"] in ("PARTIAL", "FAILED") and code in codes(result)
    assert sum(map(len, tree(tmp_path / "out").values())) <= limits.unpacked


@each_version
def test_long_names_stop(tmp_path, version):
    result = unpack(build(version, FILES[:1] + [("x" * 5000, b"")]), tmp_path / "out")
    assert result["status"] == "PARTIAL" and tree(tmp_path / "out") == {"main.dll": PROGRAM}


def test_search_limit():
    data = make_pe(rdata=struct.pack("<QQ", 1, 1) * 1000)
    assert unpack(data, "unused", Limits(searches=100))["status"] == "FAILED"


def frame(blocks, window=0x88):
    """A zstd frame of blocks with one repeated byte: (size, byte)."""
    out = b"\x28\xb5\x2f\xfd\0" + bytes([window])
    for number, (size, value) in enumerate(blocks, 1):
        out += struct.pack("<I", size << 3 | 2 | (number == len(blocks)))[:3] + value
    return out


@needs_zstd
def test_bomb_is_stopped(tmp_path):
    table = struct.pack("<IQ", 4, 2**39) + text("bomb")
    body = frame([(131072, b"A")] * 40000)  # 5 GB
    data = program("4.4", finish(struct.pack("<QQ", len(table), len(body)) + table + body))
    result = unpack(data, tmp_path / "out")
    assert result["status"] == "FAILED" and codes(result) == ["limit"] and not (tmp_path / "out").exists()
    table = struct.pack("<IQ", 4, 3_000_000) + text("bomb")  # the size in the table is a lie
    data = program("4.4", finish(struct.pack("<QQ", len(table), len(body)) + table + body))
    result = unpack(data, tmp_path / "out")
    assert result["status"] == "PARTIAL" and codes(result) == ["extra_data"]
    assert (tmp_path / "out" / "bomb").stat().st_size == 3_000_000


@needs_zstd
def test_large_window_is_refused(tmp_path):
    table = struct.pack("<IQ", 4, 1) + text("a")
    for window, status in ((0x88, "OK"), (0x89, "FAILED"), (0xF8, "FAILED")):
        body = frame([(1, b"A")], window)
        data = program("4.4", finish(struct.pack("<QQ", len(table), len(body)) + table + body))
        assert unpack(data, tmp_path / hex(window))["status"] == status


def test_missing_zstd_says_what_to_do(tmp_path, monkeypatch):
    for module in ("compression", "compression.zstd", "zstandard"):
        monkeypatch.setitem(sys.modules, module, None)
    table = struct.pack("<IQ", 4, 1) + text("a")
    body = frame([(1, b"A")])
    data = program("4.4", finish(struct.pack("<QQ", len(table), len(body)) + table + body))
    result = unpack(data, tmp_path / "out")
    assert result["status"] == "FAILED" and "zstandard" in said(result) and "3.14" in said(result)
    assert not (tmp_path / "out").exists()
    assert unpack(build("4.4"), tmp_path / "out")["status"] == "OK"  # no zstd inside


@pytest.mark.parametrize("data, status", [
    (b"", "NOT_PE"), (b"MZ", "NOT_PE"), (make_pe(), "NOT_ONEFILE"),
    (pe_44(block("", 1, b"n") + block("m", 1, b"n")), "NOT_ONEFILE"),
    (make_pe(rdata=b"\0NUITKA_ONEFILE_PARENT\0"), "FAILED")])
def test_nothing_to_extract(tmp_path, data, status):
    assert unpack(data, tmp_path / "out")["status"] == status
    assert not (tmp_path / "out").exists()


def test_analyze_names_the_command():
    result = analyze(build("4.4"))
    assert result["status"] == "ONEFILE" and "nuitka_constants.onefile" in result["message"]


def run(monkeypatch, capsys, *arguments):
    monkeypatch.setattr(sys, "argv", ["onefile", *map(str, arguments)])
    code = onefile.main()
    return code, capsys.readouterr()


def test_command(tmp_path, monkeypatch, capsys):
    source, out = tmp_path / "program.exe", tmp_path / "out"
    source.write_bytes(build("4.4", FILES + [("\x1b[31m\u202e.exe", b"")]))
    code, printed = run(monkeypatch, capsys, source, "-o", out)
    assert code == 2 and "PARTIAL" in printed.err and "main.dll" in printed.out
    assert (printed.out + printed.err).replace("\n", "").isprintable() and (printed.out + printed.err).isascii()
    source.write_bytes(build("4.4"))
    assert run(monkeypatch, capsys, source, "-o", out)[0] == 1
    assert run(monkeypatch, capsys, source, "-o", tmp_path / "second")[0] == 0
    assert run(monkeypatch, capsys, tmp_path / "missing", "-o", tmp_path / "third")[0] == 1
    monkeypatch.setattr(onefile, "Limits", lambda: Limits(file_size=10))
    code, printed = run(monkeypatch, capsys, source, "-o", tmp_path / "third")
    assert code == 1 and "TOO_LARGE" in printed.err


@each_version
@packing
def test_random_damage(tmp_path, version, packed):
    """No crash, nothing outside the folder, and with checksums no wrong file under its real name."""
    rng = random.Random(7)
    payload = (payload_28 if version == "2.8" else payload_44)(FILES, True, packed)
    assert unpack(program(version, payload), tmp_path / "good")["status"] == "OK"
    for case in range(300):
        damaged = bytearray(payload)
        for _ in range(rng.randint(1, 3)):
            damaged[rng.choice((rng.randrange(120), rng.randrange(len(payload))))] = rng.randrange(256)
        out = tmp_path / str(case) / "out"
        result = unpack(program(version, bytes(damaged)), out)
        assert not out.parent.exists() or os.listdir(out.parent) == ["out"]
        for file in result["files"]:
            if file["complete"] and file["written"]:
                assert (out / file["name"].replace("\\", os.sep)).read_bytes() in dict(FILES).values()
        if result["status"] == "OK":
            assert sorted(tree(out).values()) == sorted(dict(FILES).values())


def meaning(result):
    return [(b["name"], [(c["tag"], {k: v for k, v in c["value"].items() if k != "data_offset"})
                         for c in b["constants"]]) for b in result["blocks"]]


@needs_zstd
@pytest.mark.skipif(not REAL, reason="needs the onefile builds")
@pytest.mark.parametrize("folder", REAL, ids=lambda p: p.name)
def test_real_program(folder, tmp_path):
    result = onefile.unpack_file(next((folder / "test").glob("*.exe")), tmp_path / "out")
    assert result["status"] == "OK" and len(result["files"]) == len(tree(tmp_path / "out")) == 6
    inside = analyze_file(tmp_path / "out" / result["files"][0]["name"])
    normal = analyze_file(next((folder.parent / folder.name.replace("-onefile", "") / "test").glob("*.exe")))
    assert inside["status"] == normal["status"] == "OK" and meaning(inside) == meaning(normal)
