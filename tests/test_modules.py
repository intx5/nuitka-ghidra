"""Module classes and indicators. Pure Python, no Ghidra."""

import time

import pytest

from nuitka_labels.indicators import defang, find
from nuitka_labels.modules import KNOWN_LIBRARY, STDLIB, USER_CANDIDATE, classify


@pytest.mark.parametrize("name, expected", [
    ("__main__", USER_CANDIDATE), ("__parents_main__", USER_CANDIDATE), ("__parents_main__-preLoad", USER_CANDIDATE),
    ("shopapp.models", USER_CANDIDATE), ("__phello__.ham", STDLIB), ("json", STDLIB), ("xml.etree.ElementTree", STDLIB),
    ("multiprocessing-postLoad", STDLIB), ("requests", KNOWN_LIBRARY), ("requests.adapters", KNOWN_LIBRARY),
    ("requests_helper", USER_CANDIDATE), ("Json", USER_CANDIDATE), ("", USER_CANDIDATE), ("json\u200b", USER_CANDIDATE),
])
def test_class(name, expected):
    assert classify(name, True)[0] == expected


def test_every_class_says_that_it_rests_on_the_name():
    assert "name only" in classify("requests", True)[1]
    assert "unusual" in classify("json.decoder", True)[1]
    assert "unusual" not in classify("json.decoder", False)[1]
    assert "unusual" not in classify("multiprocessing-postLoad", True)[1]


@pytest.mark.parametrize("text, expected", [
    ("see https://a.example/x?y=1, now", [("URL", "https://a.example/x?y=1")]),
    ("tcp://10.0.0.7:4444", [("URL", "tcp://10.0.0.7:4444"), ("IP", "10.0.0.7:4444")]),
    ("10.1.2.3:8443", [("IP", "10.1.2.3:8443")]),
    ("host 192.168.0.1.", [("IP", "192.168.0.1")]),
    ("999.1.1.1 1.2.3 1.2.3.4.5 v1.2.3.4x", []),
    ("fe80::1 and ::1", [("IP", "fe80::1"), ("IP", "::1")]),
    ("12:30:45 a::b std::string ::", []),
    (r"C:\Users\Public\a.exe", [("path", r"C:\Users\Public\a.exe")]),
    (r"C:\Program Files\App\run me.exe", [("path", r"C:\Program Files\App\run me.exe")]),
    (r"run %APPDATA%\x\y.dll now", [("path", r"%APPDATA%\x\y.dll")]),
    (r"\\server\share\f.txt", [("path", r"\\server\share\f.txt")]),
    ("cat /etc/passwd; ls ~/.ssh/id_rsa", [("path", "/etc/passwd"), ("path", "~/.ssh/id_rsa")]),
    ("and/or 1/2 a/b/c text/html", []),
    (r"HKEY_CURRENT_USER\Software\X", [("registry", r"HKEY_CURRENT_USER\Software\X")]),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", [("registry", r"Software\Microsoft\Windows\CurrentVersion\Run")]),
    (r"(see HKCR\CLSID\{0000-46}), HKLM\a", [("registry", r"HKCR\CLSID\{0000-46}), HKLM\a")]),
    (r"HKCR\CLSID\{0000-46}", [("registry", r"HKCR\CLSID\{0000-46}")]),
    ("(http://a.example/b_(c))", [("URL", "http://a.example/b_(c)")]),
    ("HKLM", [("registry", "HKLM")]),
    ("nothing here", []),
])
def test_find(text, expected):
    assert find({"type": "str", "value": text}) == expected


def test_find_looks_into_containers_and_bytes():
    value = {"type": "tuple", "items": [
        {"type": "dict", "items": [[{"type": "str", "value": "u"}, {"type": "str", "value": "http://a.example"}]]},
        {"type": "bytes", "hex": b"\xff\x00ftp://b.example/\x00".hex()},
        {"type": "str", "value": "http://a.example"}]}
    assert find(value) == [("URL", "http://a.example"), ("URL", "ftp://b.example/")]


@pytest.mark.parametrize("kind, text, expected", [
    ("URL", "https://a.b.example/x.html", "hxxps[://]a[.]b[.]example/x.html"),
    ("URL", "tcp://10.0.0.7:44", "tcp[://]10[.]0[.]0[.]7:44"),
    ("IP", "10.0.0.7:44", "10[.]0[.]0[.]7:44"), ("IP", "fe80::1", "fe80[:][:]1"),
    ("path", r"\\srv.example\x", r"\\srv[.]example\x"), ("path", r"C:\a.b", r"C:\a.b"),
    ("URL", "http://a.example/\u202ex", r"hxxp[://]a[.]example/\u202ex"),
])
def test_defang(kind, text, expected):
    assert defang(kind, text) == expected


@pytest.mark.parametrize("text", ["a" * 300_000, "1." * 150_000, ":" * 300_000, "a:" * 150_000, "%a" * 150_000,
                                  "http://" * 50_000, "/etc/" * 60_000, "\\\\a" * 100_000, "0:" * 150_000])
def test_hostile_text_is_quick(text):
    start = time.monotonic()
    find({"type": "str", "value": text})
    assert time.monotonic() - start < 1


def test_brackets_do_not_take_quadratic_time():
    start = time.monotonic()
    find({"type": "str", "value": "HKLM\\" + ")" * 100_000 + " http://a/" + ")" * 100_000})
    assert time.monotonic() - start < 1
