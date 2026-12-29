"""Label names and comment text. Constants come from the program, so they may be hostile."""

import re

import pytest

from nuitka_labels.text import (COMMENT_LIMIT, comment, comment_text, identifier, labels, literal, namespaces,
                                signature)


def s(value, **more):
    return {"type": "str", "value": value, **more}


def i(value):
    return {"type": "int", "value": str(value)}


def seq(kind, *items):
    return {"type": kind, "items": list(items)}


CODE = {"type": "code", "kind": "function", "name": "run", "qualname": "Outer.run", "line": 52,
        "varnames": ["self", "n", "tmp"], "argcount": 2, "kwonly": 0, "posonly": 0, "varargs": False, "varkw": False}


@pytest.mark.parametrize(
    "value, label, text",
    [
        (s("user-agent"), "str_user_agent", "'user-agent'"),
        (s(""), "str_empty", "''"),
        (s("ölçüm"), "str_l_m", "'ölçüm'"),
        (s("日本"), "str", "'日本'"),
        (s("it's\n\\x"), "str_it_s_x", r"'it\'s\n\\x'"),
        (s("a\u202eb\u200bc"), "str_a_b_c", r"'a\u202eb\u200bc'"),
        (s("?a", utf8_hex="eda08061", lossy=True), "str_a", r"b'\xed\xa0\x80a' (UTF-8)"),
        (i(8443), "int_8443", "8443"),
        (i(-5), "int_m5", "-5"),
        ({"type": "float", "value": "1.5", "bits": ""}, "float_1_5", "1.5"),
        ({"type": "float", "value": "-inf", "bits": ""}, "float_minf", "-inf"),
        ({"type": "none"}, "none", "None"),
        ({"type": "bool", "value": True}, "bool_True", "True"),
        ({"type": "bytes", "hex": "61ff00"}, "bytes_a", r"b'a\xff\x00'"),
        ({"type": "bytearray", "hex": "6162"}, "bytearray_ab", "bytearray(b'ab')"),
        (seq("tuple", s("path"), s("key")), "tuple_path_key", "('path', 'key')"),
        (seq("tuple", i(1)), "tuple_1", "(1,)"),
        (seq("tuple"), "tuple_empty", "()"),
        (seq("list", i(1), i(2)), "list_1_2", "[1, 2]"),
        (seq("frozenset", i(1)), "frozenset_1", "frozenset({1})"),
        (seq("set"), "set_empty", "set()"),
        ({"type": "dict", "items": [[s("host"), i(1)]]}, "dict_host", "{'host': 1}"),
        ({"type": "slice", "start": i(1), "stop": {"type": "none"}, "step": i(2)}, "slice_1_None_2", "slice(1, None, 2)"),
        ({"type": "builtin", "name": "len"}, "builtin_len", "len"),
        ({"type": "special", "name": "Ellipsis"}, "special_Ellipsis", "Ellipsis"),
        ({"type": "blob", "size": 9, "sha256": "ab" * 32, "data_offset": 1}, "blob_9_bytes", "<9 bytes of data, SHA-256 " + "ab" * 32 + ">"),
        (CODE, "code_run", "<function Outer.run(self, n), line 52>"),
    ],
)
def test_label_and_text(value, label, text):
    assert labels([value]) == [label]
    assert literal(value) == text


def test_labels_are_short_plain_and_unique():
    values = [s("a b"), s("a_b"), s("a-b"), s("a_b_1"), s("x" * 500), s("x" * 501), s("a b")]
    result = labels(values)
    assert result[:2] == ["str_a_b", "str_a_b_1"]
    assert len(set(result)) == len(values)
    assert all(re.fullmatch(r"[A-Za-z0-9_]{1,48}", name) for name in result)
    assert labels(values) == result


def test_module_namespaces():
    names = ["", "__main__", "pkg.mod", "a b", "a::b", "shared", "ü", "x" * 300]
    result = namespaces(names)
    assert result[:3] == ["shared", "__main__", "pkg.mod"]
    assert len(set(result)) == len(names)
    assert all(re.fullmatch(r"[A-Za-z0-9_.\-]{1,100}", name) for name in result)


@pytest.mark.parametrize("hostile", ["{@url \"http://evil.example\" \"click\"}", "{@execute \"cmd\"}", "{{@@sym x}}", "{@"])
def test_clickable_annotations_are_disarmed_everywhere(hostile):
    for value in (s(hostile), seq("tuple", s(hostile)), {"type": "dict", "items": [[s(hostile), s("{")]]},
                  {"type": "bytes", "hex": hostile.encode().hex()}, {**CODE, "qualname": hostile, "varnames": [hostile] * 3}):
        text = comment(value, hostile, 3, "CONFIRMED", "UNCHECKED", "OK")
        assert "{@" not in text
        assert r"{\x40" in text


def test_comment_states_place_and_certainty():
    assert comment(s("x"), "pkg.mod", 7, "CONFIRMED", "UNCHECKED", "OK") == (
        "'x'\n[Nuitka pkg.mod #7: str, structure CONFIRMED, integrity UNCHECKED]")
    assert "shared #7" in comment(s("x"), "", 7, "LIKELY", "CHECKED", "OK")
    assert comment(s("x"), "m", 7, "LIKELY", "CHECKED", "PARTIAL").startswith("PARTIAL RESULT, may be damaged\n'x'\n")


def test_long_values_are_cut_and_say_so():
    text = comment(s("ab" * 100_000), "m", 0, "LIKELY", "UNCHECKED", "OK")
    assert len(text) < COMMENT_LIMIT + 200 and "cut" in text
    wide = comment(seq("list", *[i(1)] * 100_000), "m", 0, "LIKELY", "UNCHECKED", "OK")
    assert len(wide) < COMMENT_LIMIT + 200 and "cut" in wide


def test_text_is_never_html_or_several_lines():
    text = comment(s("<html><img src=x>\r\n\x00\x1b[31m\u2028"), "m", 0, "LIKELY", "UNCHECKED", "OK")
    assert not text.lower().startswith("<html")
    assert text.count("\n") == 1 and text.isascii()


@pytest.mark.parametrize("name, expected", [
    ("run", "run"), ("__init__", "__init__"), ("<lambda>", "lambda"), ("<genexpr>", "genexpr"),
    ("größe", "gru00f6u00dfe"), ("a::b {@x}", "a__b___x_"), ("", "unnamed"), ("9x", "_9x"),
])
def test_identifier(name, expected):
    assert identifier(name) == expected


def test_identifier_is_short():
    assert len(identifier("x" * 500)) <= 100


def test_signature():
    code = {**CODE, "varnames": ["self", "n", "key", "args", "more", "local"], "kwonly": 1, "varargs": True, "varkw": True}
    assert signature("Outer.run", code) == "Outer.run(self, n, *args, key, **more)"
    assert signature("f", {**CODE, "varnames": ["a"], "argcount": 1, "posonly": 1}) == "f(a, /)"
    assert signature("f", {**CODE, "varnames": ["a", "b"], "argcount": 1, "kwonly": 1}) == "f(a, *, b)"
    assert signature("f", None) == "f"


def test_function_comment_is_harmless_and_short():
    text = comment_text(["{@url x}\u202e\n"] * 100, "mod{@x}")
    assert "{@" not in text and "\u202e" not in text and "more" in text
    assert text.count("\n") <= 21
