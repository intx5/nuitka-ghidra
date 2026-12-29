"""Exceptions: custom types, chaining, finally, else, exception groups."""


class ConfigError(ValueError):
    def __init__(self, key, reason):
        super().__init__("bad config %r: %s" % (key, reason))
        self.key = key


def parse_port(text):
    try:
        port = int(text)
    except ValueError as error:
        raise ConfigError("port", "not a number") from error
    else:
        if not 0 < port < 65536:
            raise ConfigError("port", "out of range")
        return port
    finally:
        print("checked", text)


def classify(text):
    try:
        return "ok", parse_port(text)
    except ConfigError as error:
        return "error", error.key, type(error.__cause__).__name__


def raise_group():
    raise ExceptionGroup("several", [KeyError("missing"), OSError(5, "io-problem")])


def handle_group():
    caught = []
    try:
        raise_group()
    except* KeyError as group:
        caught.append(("key", len(group.exceptions)))
    except* OSError as group:
        caught.append(("os", len(group.exceptions)))
    return caught


def main():
    for text in ("8080", "70000", "http"):
        print(classify(text))
    print(handle_group())


if __name__ == "__main__":
    main()
