"""Constants for the tags that the other samples do not reach."""

import sys


def mutable_set():
    values = {"red", "green", 3}
    values.add("blue")
    return values


def type_of_none():
    return type(None)


def none_type_in_tuple(value):
    return isinstance(value, (int, type(None)))


def special_objects():
    return (1, ..., "after-ellipsis"), NotImplemented


def not_a_number():
    return float("nan")


def nested_aliases():
    return list[int], dict[str, int], int | str, tuple[int | None, ...]


def annotated(left: list[int], right: int | None = None) -> dict[str, bytes]:
    return {str(left): bytes(right or 0)}


def exceptions():
    return (KeyError, ValueError), (len, print)


def main():
    print(len(mutable_set()), type_of_none(), none_type_in_tuple(None))
    print(special_objects(), not_a_number(), nested_aliases())
    print(annotated([1], 2), exceptions(), sys.version_info[0])


if __name__ == "__main__":
    main()
