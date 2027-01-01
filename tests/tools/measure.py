"""Compare decoded constants with the truth, value by value, slot by slot.

python tests/tools/measure.py ARTIFACT_FOLDER...
"""

import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "tests" / "tools")]

import artifact  # noqa: E402
import consttruth  # noqa: E402
from nuitka_constants import analyze_file  # noqa: E402


def nested_kinds(value):
    if isinstance(value, dict):
        if "type" in value:
            yield value["type"] if value["type"] != "code" else "code:" + value["kind"]
        for item in value.values():
            yield from nested_kinds(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_kinds(item)


def measure(program, truth_folder):
    result = analyze_file(program)
    truth = consttruth.constants(truth_folder)
    found = {block["name"]: block for block in result["blocks"]}
    right, wrong, missing, kinds, tags = 0, [], [], Counter(), Counter()
    for name, values in truth.items():
        constants = found[name]["constants"] if name in found else []
        for index, value in enumerate(values):
            if index >= len(constants):
                missing.append((name, index))
            elif consttruth.comparable(constants[index]["value"]) == consttruth.comparable(value) \
                    and constants[index]["index"] == index:
                right += 1
                kinds.update(nested_kinds(value))
                tags[constants[index]["tag"]] += 1
            else:
                wrong.append((name, index, constants[index]["value"], value))
        extra = len(constants) - len(values)
        wrong += [(name, "extra", extra, None)] if extra > 0 else []
    wrong += [(name, "extra block", None, None) for name in found if name not in truth]
    return {"result": result, "total": sum(map(len, truth.values())), "right": right, "wrong": wrong,
            "missing": missing, "kinds": kinds, "tags": tags}


def program_of(folder):
    return artifact.test_file(folder), Path(folder) / "truth" / "build"


if __name__ == "__main__":
    bad = False
    for folder in sys.argv[1:]:
        report = measure(*program_of(folder))
        result = report["result"]
        print(f"{Path(folder).name:42} {result['status']:9} {result['version']['layout']} "
              f"{result['version']['structure']:9} {result['version']['integrity']:9} right {report['right']}/{report['total']} "
              f"wrong {len(report['wrong'])} missing {len(report['missing'])} issues {len(result['issues'])}")
        for item in report["wrong"][:5]:
            print("   wrong:", str(item)[:400])
        for issue in result["issues"][:5]:
            print("   issue:", issue)
        bad |= bool(report["wrong"] or report["missing"])
    sys.exit(bad)
