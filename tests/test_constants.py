"""Decoding of single constants. The bytes are written by hand from FORMAT.md."""

import json
import struct

import pytest

from nuitka_constants.decoder import Limits, decode_block


def decode(raw, count=1, layout="4.4", **limits):
    return decode_block(raw, 0, len(raw), count, layout, Limits(**limits))


def only(raw, layout="4.4"):
    constants, problem = decode(raw, 1, layout)
    assert problem is None, problem
    assert constants[0]["size"] == len(raw)
    return constants[0]["value"]


def i(value):
    return {"type": "int", "value": str(value)}


def s(value):
    return {"type": "str", "value": value}


def f(value, bits):
    return {"type": "float", "value": value, "bits": bits}


NONE = {"type": "none"}


@pytest.mark.parametrize("layout", ["2.8", "4.4"])
@pytest.mark.parametrize(
    "raw, expected",
    [
        (b"n", NONE),
        (b"t", {"type": "bool", "value": True}),
        (b"F", {"type": "bool", "value": False}),
        (b"l\x00", i(0)),
        (b"l\xac\x02", i(300)),
        (b"q\x05", i(-5)),
        (b"g\x01\xff\xff\xff\xff\x07", i(2147483647)),
        (b"G\x03\x02\x00\x01", i(-(2 * 2**62 + 1))),
        (b"f" + struct.pack("<d", 1.5), f("1.5", "3ff8000000000000")),
        (b"Z\x00", f("0.0", "0000000000000000")),
        (b"Z\x01", f("-0.0", "8000000000000000")),
        (b"Z\x02", f("nan", "7ff8000000000000")),
        (b"Z\x03", f("-nan", "fff8000000000000")),
        (b"Z\x04", f("inf", "7ff0000000000000")),
        (b"Z\x05", f("-inf", "fff0000000000000")),
        (b"j" + struct.pack("<dd", 1.0, 2.0),
         {"type": "complex", "real": f("1.0", "3ff0000000000000"), "imag": f("2.0", "4000000000000000")}),
        (b"JZ\x00f" + struct.pack("<d", 2.0),
         {"type": "complex", "real": f("0.0", "0" * 16), "imag": f("2.0", "4000000000000000")}),
        (b"s", s("")),
        (b"wx", s("x")),
        (b"aname\0", s("name")),
        ("uağ ü\0".encode(), s("ağ ü")),
        (b"v\x03a\0b", s("a\0b")),
        (b"cab\0", {"type": "bytes", "hex": "6162"}),
        (b"c\0", {"type": "bytes", "hex": ""}),
        (b"b\x03a\0b", {"type": "bytes", "hex": "610062"}),
        (b"d\xff", {"type": "bytes", "hex": "ff"}),
        (b"B\x02\x00\x01", {"type": "bytearray", "hex": "0001"}),
        (b"T\x02l\x01p", {"type": "tuple", "items": [i(1), i(1)]}),
        (b"T\x02T\x01np", {"type": "tuple", "items": [{"type": "tuple", "items": [NONE]}] * 2}),
        (b"L\x00", {"type": "list", "items": []}),
        (b"P\x01n", {"type": "frozenset", "items": [NONE]}),
        (b"S\x01l\x03", {"type": "set", "items": [i(3)]}),
        (b":nl\x01n", {"type": "slice", "start": NONE, "stop": i(1), "step": NONE}),
        (b";l\x00l\x05l\x01", {"type": "range", "start": i(0), "stop": i(5), "step": i(1)}),
        (b"Oint\0", {"type": "builtin", "name": "int"}),
        (b"EKeyError\0", {"type": "exception", "name": "KeyError"}),
        (b"M\x00", {"type": "builtin_type", "name": "NoneType"}),
        (b"M\x0a", {"type": "builtin_type", "name": "UnionType"}),
        (b"Q\x00", {"type": "special", "name": "Ellipsis"}),
        (b"Q\x02", {"type": "special", "name": "sys.version_info"}),
        (b"AOlist\0T\x01Oint\0", {"type": "generic_alias", "origin": {"type": "builtin", "name": "list"},
                                  "args": {"type": "tuple", "items": [{"type": "builtin", "name": "int"}]}}),
        (b"HT\x01M\x00", {"type": "union", "args": {"type": "tuple", "items": [{"type": "builtin_type", "name": "NoneType"}]}}),
        (b"X\x03abc", {"type": "blob", "size": 3, "data_offset": 2,
                        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}),
    ],
)
def test_value(raw, expected, layout):
    assert only(raw, layout) == expected


def test_dict_length_differs_between_layouts():
    expected = {"type": "dict", "items": [[i(1), s("a")], [i(2), s("b")]]}
    assert only(b"D\x02l\x01l\x02wawb", "2.8") == expected
    assert only(b"D\x01l\x01l\x02wawb", "4.4") == expected


def test_new_dict_tags():
    assert only(b"U") == {"type": "dict", "items": []}
    assert only(b"N\x00wkl\x07") == {"type": "dict", "items": [[s("k"), i(7)]]}
    for raw in (b"U", b"N\x00wkl\x07"):
        assert decode(raw, 1, "2.8")[1]["code"] == "unknown_tag"


def test_function_code_object():
    raw = b"C\xc1\x01adeep_method\0\x33T\x02aself\0avalue\0\x02uOuter.Middle.Inner\0"
    value = only(raw)
    assert value["type"] == "code" and value["kind"] == "function"
    assert value["name"] == "deep_method"
    assert value["qualname"] == "Outer.Middle.Inner.deep_method"
    assert value["line"] == 52
    assert value["varnames"] == ["self", "value"]
    assert (value["argcount"], value["kwonly"], value["posonly"]) == (2, 0, 0)
    assert value["execution"] == "normal"


def test_code_object_optional_fields():
    # free variables, keyword-only and positional-only counts, async generator, *a, **k
    raw = b"C\xfe\x07af1\0\x00T\x01wx\x01T\x01wy\x00\x01"
    value = only(raw)
    assert value["freevars"] == ["y"]
    assert (value["kwonly"], value["posonly"]) == (1, 2)
    assert value["execution"] == "async_generator"
    assert value["varargs"] and value["varkw"]


def test_other_code_objects():
    assert only(b"K\x00")["qualname"] == "<module>"
    klass = only(b"W\x01wC\x04T\x00aOuter\0")
    assert (klass["kind"], klass["qualname"], klass["line"]) == ("class", "Outer.C", 5)
    genexpr = only(b"Y\xd3\x01\x08T\x01u.0\0uf.<locals>\0T\x01wn")
    assert genexpr["qualname"] == "f.<locals>.<genexpr>"
    assert genexpr["freevars"] == ["n"] and genexpr["execution"] == "generator"


def test_text_that_json_cannot_hold_keeps_its_bytes():
    surrogate = only(b"u\xed\xb2\x80ab\0")
    assert surrogate["utf8_hex"] == "edb2806162" and surrogate["lossy"] is True
    json.dumps(surrogate).encode("ascii")
    constants, problem = decode(b"uab\xff\0n", 2)
    assert problem is None
    assert constants[0]["value"]["utf8_hex"] == "6162ff"
    assert constants[0]["value"]["invalid"] is True
    assert constants[0]["warnings"] == ["invalid_text"] and "warnings" not in constants[1]
    assert constants[1]["value"] == NONE


def test_nan_payload_and_huge_integer_are_kept():
    assert only(b"f" + bytes.fromhex("010000000000f87f"))["bits"] == "7ff8000000000001"
    parts = 3000
    raw = b"g" + bytes([parts & 0x7F | 0x80, parts >> 7]) + b"\x01" * parts
    number = int(only(raw)["value"], 16)
    assert number == sum(1 << (31 * n) for n in range(parts))


def test_index_tag_and_offset_are_stored():
    constants, _ = decode(b"nl\x05aab\0", 3)
    assert [(c["index"], c["tag"], c["offset"], c["size"]) for c in constants] == [
        (0, "n", 0, 1), (1, "l", 1, 2), (2, "a", 3, 4)]


def test_previous_at_top_level_keeps_its_own_slot():
    constants, _ = decode(b"waplll\x01"[:3], 2)
    assert constants[1]["tag"] == "p" and constants[1]["value"] == s("a")


@pytest.mark.parametrize(
    "raw, count, layout, code, offset, kept",
    [
        (b"n\x7fn", 3, "4.4", "unknown_tag", 1, 1),
        (b"nT\x02n\x7f", 2, "4.4", "unknown_tag", 4, 1),
        (b"e\x00", 1, "4.4", "unknown_tag", 0, 0),
        (b"C\x00", 1, "2.8", "unknown_tag", 0, 0),
        (b"nl", 2, "4.4", "out_of_bounds", 2, 1),
        (b"nl\x80", 2, "4.4", "out_of_bounds", 3, 1),
        (b"nl\x80\x00", 2, "4.4", "bad_value", 2, 1),
        (b"nl\xff\xff\xff\xff\x07", 2, "4.4", "bad_value", 2, 1),
        (b"naab", 2, "4.4", "out_of_bounds", 2, 1),
        (b"nb\x09ab", 2, "4.4", "out_of_bounds", 2, 1),
        (b"nT\xff\xff\xff\xff\x0fn", 2, "4.4", "out_of_bounds", 2, 1),
        (b"nZ\x06", 2, "4.4", "bad_value", 2, 1),
        (b"nM\x0b", 2, "4.4", "bad_value", 2, 1),
        (b"nQ\x03", 2, "4.4", "bad_value", 2, 1),
        (b"nq\x00", 2, "4.4", "bad_value", 2, 1),
        (b"C\x02wf\x00T\x00\x00T\x00", 1, "4.4", "bad_value", 8, 0),
        (b"p", 1, "4.4", "bad_value", 0, 0),
        (b"T\x01p", 1, "4.4", "bad_value", 2, 0),
        (b"n.", 3, "4.4", "count_mismatch", 1, 1),
        (b"nn", 1, "4.4", "count_mismatch", 1, 1),
        (b"nwab", 2, "4.4", "count_mismatch", 3, 2),
        (b"C\x80\x80\x80\x01wf\x00T\x00\x00", 1, "4.4", "bad_value", 1, 0),
        (b"C\x00l\x01\x00T\x00\x00", 1, "4.4", "bad_value", 2, 0),
    ],
)
def test_damage_stops_and_keeps_earlier_constants(raw, count, layout, code, offset, kept):
    constants, problem = decode(raw, count, layout)
    assert (problem["code"], problem["offset"], len(constants)) == (code, offset, kept)


def test_limits():
    assert decode(b"T\x01" * 65 + b"n")[1]["code"] == "limit"
    assert decode(b"T\x01" * 60 + b"n")[1] is None
    assert decode(b"nnnn", 4, constants=3)[1]["code"] == "limit"
    huge = b"g\xa0\x8d\x06" + b"\x01" * 100_000
    assert decode(huge)[1] is None
    assert decode(huge, integer_parts=99_999)[1]["code"] == "limit"
    # Each level doubles the text that the output would hold.
    bomb = b"T\x02" * 60 + b"u" + b"x" * 100 + b"\0" + b"p" * 60
    assert decode(bomb)[1]["code"] == "limit"


S09_28 = (
    b"S\x03ared\x00l\x03agreen\x00aadd\x00T\x01ablue\x00T\x02Oint\x00M\x00aprint\x00"
    b"T\x02T\x03l\x01Q\x00uafter-ellipsis\x00Q\x01Z\x02T\x04AOlist\x00T\x01Oint\x00AOdict\x00T\x02Ostr\x00Oint\x00"
    b"HT\x02Oint\x00Ostr\x00AOtuple\x00T\x02HT\x02Oint\x00M\x00Q\x00"
    b"D\x03aleft\x00aright\x00areturn\x00AOlist\x00T\x01Oint\x00HT\x02Oint\x00M\x00AOdict\x00T\x02Ostr\x00Obytes\x00"
)


def test_bytes_written_by_nuitka_for_s09():
    """Cut from a real 2.8.10 build; the expected values are read from s09_tags.py."""
    constants, problem = decode(S09_28, 9, "2.8")
    assert problem is None
    b = lambda name: {"type": "builtin", "name": name}
    t = lambda *items: {"type": "tuple", "items": list(items)}
    alias = lambda name, *items: {"type": "generic_alias", "origin": b(name), "args": t(*items)}
    union = lambda *items: {"type": "union", "args": t(*items)}
    none_type = {"type": "builtin_type", "name": "NoneType"}
    dots, not_implemented = ({"type": "special", "name": n} for n in ("Ellipsis", "NotImplemented"))
    values = [c["value"] for c in constants]
    assert values[0] == {"type": "set", "items": [s("red"), i(3), s("green")]}
    assert values[3] == t(b("int"), none_type)
    assert values[5] == t(t(i(1), dots, s("after-ellipsis")), not_implemented)
    assert values[7] == t(alias("list", b("int")), alias("dict", b("str"), b("int")),
                          union(b("int"), b("str")), alias("tuple", union(b("int"), none_type), dots))
    assert values[8] == {"type": "dict", "items": [
        [s("left"), alias("list", b("int"))], [s("right"), union(b("int"), none_type)],
        [s("return"), alias("dict", b("str"), b("bytes"))]]}
