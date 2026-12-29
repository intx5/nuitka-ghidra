"""python -m nuitka_constants FILE [-o OUTPUT]"""

import argparse
import sys

from . import analyze_file, to_json


def main():
    parser = argparse.ArgumentParser(
        prog="nuitka_constants",
        description="Write the constants of a Nuitka program as JSON. The program is not run.",
        epilog="Exit code: 0 all read, 2 read with problems, 1 nothing read.")
    parser.add_argument("file")
    parser.add_argument("-o", "--output", help="write here and not to standard output")
    options = parser.parse_args()
    result = analyze_file(options.file)
    text = to_json(result) + "\n"
    if options.output:
        with open(options.output, "w", encoding="ascii") as file:
            file.write(text)
    else:
        sys.stdout.write(text)
    print(f"{result['status']}: {result['message']}", file=sys.stderr)
    return {"OK": 0, "PARTIAL": 2, "AMBIGUOUS": 2}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
