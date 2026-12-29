"""Nuitka user plugin for GCC builds: keep the symbols, then strip the program.

Nuitka edits the resources of a Windows program after linking. That moves data in
the file and leaves its symbol table pointer stale, so symbols cannot be read from
the finished program. This plugin acts between the two steps:

1. copy the linker output, with symbols, to <name>.linked<suffix>
2. strip the program in place, which is where "-s" strips it in a normal build
3. let Nuitka continue
"""

import shutil
import subprocess
from pathlib import Path

from nuitka.plugins.PluginBase import NuitkaPluginBase


def keep_symbols_and_strip(program: Path) -> None:
    dist = program.parent
    shutil.copyfile(program, dist.with_name(f"{program.stem}.linked{program.suffix}"))
    # Use the strip program that belongs to the compiler of this build.
    report = dist.with_suffix(".build") / "scons-report.txt"
    path = next(
        line.removeprefix("PATH=")
        for line in report.read_text("utf-8", "replace").splitlines()
        if line.startswith("PATH=")
    )
    strip = shutil.which("strip", path=path)
    if strip is None:
        raise FileNotFoundError("strip is not on the build PATH")
    subprocess.run([strip, "--strip-all", str(program)], check=True, timeout=120)


class NuitkaPluginKeepLinked(NuitkaPluginBase):
    plugin_name = "keep-linked"
    plugin_desc = "Keep the linker output with symbols, then strip the program."

    @staticmethod
    def onCompilationStartChecks():
        # Plugins load before the options are set, and this module needs them.
        from nuitka import MainControl

        original = MainControl.executePostProcessing

        def strip_first(result_filename):
            keep_symbols_and_strip(Path(result_filename))
            original(result_filename)

        MainControl.executePostProcessing = strip_first
