"""Read the constants that Nuitka stores in compiled programs for Windows, Linux and macOS.

The programs are only read, never run. The result is plain data for JSON.
"""

import json
import os

from .analysis import SCHEMA_VERSION, analyze
from .decoder import Limits

__all__ = ["SCHEMA_VERSION", "Limits", "analyze", "analyze_file", "to_json"]


def analyze_file(path, limits=None):
    limits = limits or Limits()
    name = os.path.basename(path)
    with open(path, "rb") as file:
        data = file.read(limits.file_size + 1)
    if len(data) > limits.file_size:
        result = analyze(b"", name, limits)
        result["file"].update(size=os.path.getsize(path), sha256=None)
        result.update(status="TOO_LARGE", message=f"The file is larger than {limits.file_size} bytes.")
        return result
    return analyze(data, name, limits)


def to_json(result):
    """Plain ASCII and strict JSON, so that any reader gets the same values."""
    return json.dumps(result, ensure_ascii=True, allow_nan=False, indent=1)
