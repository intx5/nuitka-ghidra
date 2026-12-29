"""Like measure.py, for a local Nuitka build folder that has a blob but no program.

python tests/tools/measure_blob.py BLOB BUILD_FOLDER
"""

import sys
import tempfile
from pathlib import Path

import measure
from makepe import make_pe, pe_44

blob, folder = Path(sys.argv[1]).read_bytes(), sys.argv[2]
program = pe_44(blob) if blob.startswith(b".") else make_pe(resources=[(10, 3, blob)])
with tempfile.NamedTemporaryFile(suffix=".exe") as file:
    file.write(program)
    file.flush()
    report = measure.measure(file.name, folder)
result = report["result"]
print(result["status"], result["version"]["layout"], result["version"]["structure"], result["version"]["integrity"], result["totals"])
print(f"right {report['right']}/{report['total']} wrong {len(report['wrong'])} missing {len(report['missing'])}")
print("tags", dict(report["tags"].most_common()))
print("types, nested included", dict(report["kinds"].most_common()))
for item in report["wrong"][:5] + result["issues"][:5]:
    print("  ", str(item)[:500])
sys.exit(bool(report["wrong"] or report["missing"]))
