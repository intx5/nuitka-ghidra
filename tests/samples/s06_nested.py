"""Nested containers, repeated values, and indicator-like strings.

The addresses use names and ranges reserved for documentation (RFC 2606 and
RFC 5737). Nothing here is opened, resolved or contacted.
"""

SETTINGS = {
    "servers": [
        {"host": "192.0.2.10", "port": 8443, "tags": ("primary", "eu")},
        {"host": "198.51.100.7", "port": 8443, "tags": ("backup", "us")},
    ],
    "limits": {"retry": 3, "timeout": 2.5, "enabled": True, "proxy": None},
    ("tuple", "key"): {1: {2: {3: {4: "deep-value"}}}},
    "empty": ({}, [], (), "", b""),
}

INDICATORS = (
    "https://updates.example.com/api/v1/check?id=42",
    "http://example.invalid/payload.bin",
    "C:\\Users\\Public\\sample\\config.ini",
    "HKEY_CURRENT_USER\\Software\\ExampleVendor\\Run",
    "203.0.113.55",
)

REPEATED = [None, None, True, True, False, "same", "same", 7, 7]


def lookup(path, table):
    for key in path:
        table = table[key]
    return table


def choose_mode(letter):
    return letter in {"r", "w", "rw", "append"}


def slices(values):
    return values[1:6:2], values[::-1], values[:3]


def builtin_mix():
    return [int, str, len, range(2, 20, 3), Ellipsis, NotImplemented, ValueError]


# These two use no constants, so their machine code is the same and a linker may
# place both at one address. Then neither name alone is right for that address.
def unwrap(value):
    return value


def passthrough(value):
    return value


def main():
    print(lookup((("tuple", "key"), 1, 2, 3, 4), SETTINGS))
    print(sorted(str(key) for key in SETTINGS))
    print(len(INDICATORS), REPEATED.count("same"))
    print(choose_mode("rw"), choose_mode("x"))
    print(slices("abcdefgh"), unwrap(1), passthrough(2))
    print(len(builtin_mix()))


if __name__ == "__main__":
    main()
