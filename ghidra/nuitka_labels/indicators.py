"""Find URLs, IP addresses, file paths and registry keys in constants.

They are only shown, never opened or contacted.
"""

import ipaddress
import re

from .text import escape

URL, IP, PATH, REGISTRY = "URL", "IP", "path", "registry"
_TEXT_LIMIT = 100_000  # characters of one text
_FOUND_LIMIT = 50  # per constant
_DEPTH = 64

_REST = r"[^\s\"'<>|*?`\x00-\x1f]"
_URL = re.compile(r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s\"'<>\\^`{|}\x00-\x1f]{1,2000}")
_IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\.?\w)(?::[0-9]{1,5}(?!\w))?")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{3,39}(?![\w:])")
_PATHS = re.compile(
    rf"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/]){_REST}{{0,1000}}"
    rf"|%[A-Za-z_()0-9]{{2,40}}%[\\/]{_REST}{{0,1000}}"
    rf"|(?<!\\)\\\\[\w.$?\-]{{1,100}}\\{_REST}{{1,1000}}"
    r"|(?<![\w./:~%\-])/(?:etc|tmp|home|root|usr|var|opt|s?bin|dev|proc|sys|run|mnt|srv|boot|Library|Users|private|Applications)"
    r"/[^\s\"'<>:;,|)\x00-\x1f]{1,1000}"
    r"|(?<![\w/])~/[^\s\"'<>:;,|)\x00-\x1f]{1,1000}")
_WHOLE_PATH = re.compile(r"(?:[A-Za-z]:[\\/](?![\\/])|%[A-Za-z_()0-9]{2,40}%[\\/])[^\"<>|*?\x00-\x1f]{1,300}")
_REGISTRY = re.compile(
    r"\b(?:HKEY_[A-Z_]{4,30}|HKLM|HKCU|HKCR|HKCC)\b(?:\\[^\"'<>\x00-\x1f]{0,500})?"
    r"|(?<![\w\\])(?i:software|system)\\(?i:microsoft|classes|wow6432node|policies|currentcontrolset)\b(?:\\[^\"'<>\x00-\x1f]{0,500})?")
_PAIRS = {")": "(", "]": "[", "}": "{"}


def _without_ending(text):
    """Without the punctuation of the sentence around it. Brackets that belong to the text stay."""
    while text and (text[-1] in ".,;:!" or text[-1] in _PAIRS and text.count(text[-1]) > text.count(_PAIRS[text[-1]])):
        text = text[:-1]
    return text


def _texts(value):
    """All texts inside a constant, without recursion that a hostile value could exhaust."""
    waiting = [(value, 0)]
    while waiting:
        item, depth = waiting.pop()
        if isinstance(item, list):
            waiting += [(part, depth + 1) for part in reversed(item) if depth < _DEPTH]
        elif isinstance(item, dict):
            kind = item.get("type")
            if kind == "str":
                yield item["value"]
            elif kind in ("bytes", "bytearray"):
                raw = bytes.fromhex(item["hex"][:2 * _TEXT_LIMIT])
                yield "".join(chr(b) if 32 <= b < 127 else "\0" for b in raw)
            elif kind != "code":
                waiting += [(item[key], depth + 1) for key in ("args", "origin", "step", "stop", "start", "items") if key in item]


def _ipv4(match):
    text = match.group()
    return all(int(part) < 256 for part in text.partition(":")[0].split("."))


def _ipv6(match):
    text = match.group()
    if text.count(":") < 2 or not any(c.isdigit() for c in text):
        return False
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _in_text(text):
    text = text[:_TEXT_LIMIT]
    for match in _URL.finditer(text):
        yield URL, _without_ending(match.group())
    for match in _IPV4.finditer(text):
        if _ipv4(match):
            yield IP, match.group()
    if "::" in text or text.count(":") > 6:
        for match in _IPV6.finditer(text):
            if _ipv6(match):
                yield IP, match.group()
    if _WHOLE_PATH.fullmatch(text):
        yield PATH, text
    else:
        for match in _PATHS.finditer(text):
            yield PATH, _without_ending(match.group())
    for match in _REGISTRY.finditer(text):
        yield REGISTRY, _without_ending(match.group())


def find(value):
    """[(kind, text)] for one decoded constant, each only once."""
    found = {}
    for text in _texts(value):
        for item in _in_text(text):
            found.setdefault(item)
            if len(found) >= _FOUND_LIMIT:
                return list(found)
    return list(found)


def defang(kind, text):
    """The text in a form that nothing turns into a link."""
    if kind == URL:
        scheme, _, rest = text.partition("://")
        host = re.match(r"[^/?#]*", rest).group()
        scheme = re.sub("^http", "hxxp", scheme, flags=re.I)
        text = f"{scheme}[://]{host.replace('.', '[.]')}{rest[len(host):]}"
    elif kind == IP:
        text = text.replace(":", "[:]") if text.count(":") > 1 else text.replace(".", "[.]")
    elif kind == PATH and text.startswith("\\\\"):
        host, slash, rest = text[2:].partition("\\")
        text = "\\\\" + host.replace(".", "[.]") + slash + rest
    return escape(text, backslash=False)
