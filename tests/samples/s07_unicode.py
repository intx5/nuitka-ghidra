"""Text and bytes: Turkish, CJK, emoji, NUL bytes, surrogates, identifiers."""

GREETINGS = {
    "tr": "Günaydın, ışığı söndür! ĞÜŞİÖÇ ğüşıöç",
    "ja": "おはようございます",
    "ar": "صباح الخير",
    "el": "Καλημέρα",
    "emoji": "🐍🔍👩‍💻",
}

WITH_NUL = "before\0after"
LONE_SURROGATE = "x\udc80y"
SINGLE_ASCII = "Q"
SINGLE_WIDE = "ş"
MULTILINE = "line one\nline two\ttabbed\r\n"

RAW_BYTES = b"\x00\x01\x02\xfe\xff"
PLAIN_BYTES = b"plain-bytes"
SINGLE_BYTE = b"\x7f"


def ölçüm_yap(değer):
    """Türkçe adlı fonksiyon."""
    birim = "santimetre"
    return "%s %s" % (değer, birim)


def byte_lengths(table):
    return {name: len(text.encode("utf-8")) for name, text in table.items()}


def mutable_bytes():
    return bytearray(b"mutable\x00buffer")


def main():
    print(byte_lengths(GREETINGS))
    print(ascii(ölçüm_yap(42)))
    print(len(WITH_NUL), ascii(LONE_SURROGATE), SINGLE_ASCII, ascii(SINGLE_WIDE))
    print(repr(MULTILINE), RAW_BYTES, PLAIN_BYTES, SINGLE_BYTE, mutable_bytes())


if __name__ == "__main__":
    main()
