"""Compile one sample for Linux or macOS, on Linux, and split it into a test file and its truth.

    python tests/tools/build_other.py --sample s01_class --target linux-arm64 --out FOLDER
        [--compiler GCC] [--python FOLDER] [--sdk FOLDER]

The output has the same form as the one of build_sample.py. Nuitka runs here and writes the C code. It calls
this script as its compiler, which calls the real one for the target:

    linux-x86_64   gcc
    linux-arm64    a GCC for ARM64, given with --compiler
    macos-arm64    clang and ld64.lld with the options that Nuitka uses on macOS, and the system headers and
    macos-x86_64   libSystem.tbd in the folder --sdk. This is not Apple's compiler and linker.

--python is the folder of a Python for the target. The finished program is never executed.
"""

import argparse
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import artifact

TOOLS = Path(__file__).resolve().parent
SAMPLES = TOOLS.parent / "samples"
TARGETS = ("linux-x86_64", "linux-arm64", "macos-arm64", "macos-x86_64")
_SETTINGS = "NUITKA_GHIDRA_BUILD"
# Options of GCC that clang does not have or that would choose another way to store the constants.
_GCC_ONLY = ("-flto", "-fuse-linker-plugin", "-fno-fat-lto-objects", "-fcompare-debug", "-fno-var-tracking", "-fpartial-inlining",
             "-ftrack-macro-expansion", "-feliminate-unused-debug-types", "-freorder-functions", "-Wno-psabi",
             "-D_NUITKA_CONSTANTS_FROM_")


def compile_for(settings, arguments):
    """One call of the compiler by Nuitka."""
    compiler, python = settings["compiler"], settings["python"]
    if "-c" not in arguments and "-o" not in arguments:
        return subprocess.call([settings["asked"], *arguments])
    if python:
        own = f"{sys.base_prefix}/"
        arguments = [f"-I{python}/include/python3.12" if a == "-Istable_includes/python" or a.startswith(f"-I{own}include")
                     else f"-L{python}/lib" if a == f"-L{own}lib" else a for a in arguments]
    if settings["system"] == "linux" and settings["arch"] == "arm64":
        arguments = [a.replace("elf64-x86-64", "elf64-littleaarch64") for a in arguments]
    output = arguments[arguments.index("-o") + 1]
    linking = "-c" not in arguments
    if settings["system"] == "macos":
        arguments = _for_macos(settings, arguments, output, linking)
    done = subprocess.call([compiler, *arguments])
    if linking and not done:
        shutil.copyfile(output, settings["linked"])
    return done


def _for_macos(settings, arguments, output, linking):
    sdk, arch = settings["sdk"], settings["arch"]
    common = [f"--target={arch}-apple-macos11.0", "-flto"]
    if not linking:
        kept = [a for a in arguments if not a.startswith(_GCC_ONLY)]
        if output.startswith("__constants_data"):  # not part of a build for macOS
            Path(settings["work"], "empty.c").write_text("")
            return [*common, "-c", "-o", output, str(Path(settings["work"], "empty.c"))]
        return [*common, "-D_NUITKA_CONSTANTS_FROM_MACOS_SECTION=1", "-isystem", f"{sdk}/include", *kept]
    (blob,) = Path(".").rglob("__constant*.bin")
    section = blob.stem.lstrip("_") + ("" if blob.stem.endswith("s") else "_bin")
    objects = next(a for a in arguments if a.startswith("@"))
    return [*common, "-fuse-ld=lld", "-nostdlib", "-g", "-O3", "-o", output, objects, f"-L{settings['python']}/lib", "-lpython3.12",
            "-Wl,-Z", f"-Wl,-syslibroot,{sdk}", f"{sdk}/libSystem.tbd", "-Wl,-platform_version,macos,11.0,11.0", "-Wl,-headerpad_max_install_names",
            f"-Wl,-sectcreate,{section},{section},{blob}", f"-Wl,-object_path_lto,{settings['work']}/lto.o"]


def main():
    if _SETTINGS in os.environ:
        # Without the settings, this script can never start itself again in place of a compiler.
        sys.exit(compile_for(json.loads(os.environ.pop(_SETTINGS)), sys.argv[1:]))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", required=True)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--compiler")
    parser.add_argument("--python", type=Path)
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--more", action="append", default=[], help="another option for Nuitka")
    options = parser.parse_args()
    system, _, arch = options.target.partition("-")
    if options.target != "linux-x86_64" and not options.python or system == "macos" and not options.sdk:
        parser.error("this target needs --python, and macOS also --sdk")
    # Full paths, because Nuitka puts the folder of this script's stand-in for gcc first in PATH.
    compiler = shutil.which(options.compiler or ("gcc" if system == "linux" else "clang"))
    asked = compiler if system == "linux" else shutil.which("gcc")  # tells Nuitka its version
    if not compiler or not asked:
        parser.error("the compiler was not found")

    work, out = options.work.resolve(), options.out.resolve()
    (work / "bin").mkdir(parents=True)
    (out / "test").mkdir(parents=True)
    (out / "truth" / "build").mkdir(parents=True)
    wrapper = work / "bin" / "gcc"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -B "{Path(__file__).resolve()}" "$@"\n')
    wrapper.chmod(0o755)
    linked = work / "linked"
    settings = {"compiler": compiler, "asked": asked, "system": system, "arch": arch, "linked": str(linked), "work": str(work),
                "python": str(options.python.resolve()) if options.python else None,
                "sdk": str(options.sdk.resolve()) if options.sdk else None}
    command = [sys.executable, "-m", "nuitka", "--standalone", "--unstripped", "--assume-yes-for-downloads", "--disable-ccache",
               f"--output-dir={work}", *options.more, str(SAMPLES / f"{options.sample}.py")]
    done = subprocess.run(command, env={**os.environ, "CC": str(wrapper), _SETTINGS: json.dumps(settings)}, timeout=3000)
    # Nuitka may not be able to finish the folder for another system. The program itself is complete then.
    if not linked.exists():
        raise SystemExit(f"no program was linked, Nuitka ended with {done.returncode}")

    build, truth = work / f"{options.sample}.build", out / "truth"
    with_symbols, test_file = truth / f"{options.sample}.unstripped", out / "test" / f"{options.sample}.bin"
    shutil.copyfile(linked, with_symbols)
    subprocess.run(["llvm-strip", "--strip-all", "-o", str(test_file), str(linked)], check=True)
    symbols = with_symbols.name
    if system == "macos":
        symbols = f"{options.sample}.dwarf"
        subprocess.run(["dsymutil", "--flat", "-o", str(truth / symbols), str(linked)], check=True)
    c_files = []
    for path in sorted(build.iterdir()):
        if path.suffix in {".c", ".h", ".const", ".bin", ".txt"}:
            shutil.copyfile(path, truth / "build" / path.name)
            c_files += [path] if path.suffix == ".c" else []
    (blob,) = build.rglob("__constant*.bin")
    shutil.copyfile(blob, truth / "build" / blob.name)
    image, names = test_file.read_bytes(), artifact.body_names(c_files)
    if leaked := artifact.names_present(names, image):
        raise artifact.ArtifactError(f"symbols left in the test file: {leaked[:3]}")
    if image.count(blob.read_bytes()) != 1:
        raise artifact.ArtifactError("the blob of this build is not once in the test file")
    version = subprocess.run([compiler, "--version"], capture_output=True, text=True, check=True).stdout.partition("\n")[0]
    manifest = {
        "sample": options.sample, "source_sha256": artifact.sha256((SAMPLES / f"{options.sample}.py").read_bytes()),
        "nuitka": importlib.metadata.version("nuitka"), "python": platform.python_version(), "compiler": options.target,
        "compiler_identity": {"path": Path(compiler).name, "version": version}, "nuitka_finished": done.returncode == 0,
        "same_build": {"method": "stripped copy", "symbols": symbols},
        "function_bodies_in_c": len(names),
        "files": {path.relative_to(out).as_posix(): artifact.sha256(path.read_bytes())
                  for path in sorted(out.rglob("*")) if path.is_file()},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), "utf-8")
    print(json.dumps({key: value for key, value in manifest.items() if key != "files"}, indent=2))


if __name__ == "__main__":
    main()
