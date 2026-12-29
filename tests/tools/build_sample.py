"""Compile one sample on Windows and split it into a test file and its truth.

One Nuitka run produces both sides:

    <out>/test/<sample>.exe     no symbols, this is what the tool will analyse
    <out>/truth/                symbols, generated C code, constants, reports
    <out>/manifest.json         versions, flags, hashes and the checks below

With MSVC the symbols are only in the PDB, so the finished program is the test
file. With MinGW64 the keep_linked plugin saves the linker output with symbols and
strips the program before Nuitka finishes it; code and data must stay identical.

With --mode plain, MSVC builds exactly as a user would: no symbols and no changed flags.
There is no symbol file then, and the program is only compared with symbol builds.

With --mode onefile, the result is one packed program for testing that it is recognized as
such. It has no truth, only a manifest.

The compiled program is never executed.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pefile

import artifact

TOOLS = Path(__file__).resolve().parent
SAMPLES = TOOLS.parent / "samples"

# --unstripped passes /DEBUG to the MSVC linker, and /DEBUG silently turns off
# /OPT:REF and /OPT:ICF. A normal release build has both, so restore them.
MSVC_LINK_FLAGS = "/OPT:REF /OPT:ICF"

# Left out to keep the build below an hour: pip and setuptools, which HTTPie only needs for
# its plugins, and the lexers of Pygments, which are mostly tables. No sample is ever run.
MORE_OPTIONS = {
    "s10_httpie": ["--nofollow-import-to=pip,setuptools,_distutils_hack,pygments.lexers.*"],
}


def nuitka_command(sample: str, compiler: str, work: Path, mode: str) -> list[str]:
    # Do not add --no-progressbar: with it, every download in 2.8.10 fails with
    # "NoneType takes no arguments".
    return [
        sys.executable,
        "-m",
        "nuitka",
        "--onefile" if mode == "onefile" else "--standalone",
        *(["--unstripped"] if mode == "symbols" else []),
        *(
            ["--msvc=latest"]
            if compiler == "msvc"
            else ["--mingw64", f"--user-plugin={TOOLS / 'keep_linked.py'}"]
        ),
        "--assume-yes-for-downloads",
        "--disable-ccache",
        f"--output-dir={work}",
        f"--report={work / 'compilation-report.xml'}",
        *MORE_OPTIONS.get(sample, []),
        str(SAMPLES / f"{sample}.py"),
    ]


def scons_report(build_dir: Path) -> dict[str, str]:
    lines = (build_dir / "scons-report.txt").read_text("utf-8", "replace").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def find_tool(name: str, report: dict[str, str]) -> str:
    """Tool from the same compiler installation that Nuitka used."""
    found = shutil.which(name, path=report.get("PATH", ""))
    if found is None:
        raise artifact.ArtifactError(f"{name} is not on the build PATH")
    return found


def find_msvc(linker_version: str) -> str:
    """cl.exe of the toolset whose linker wrote the executable.

    Nuitka's report does not contain the MSVC paths, so ask vswhere and match
    the toolset folder ("14.44.35207") with the version in the PE header.
    """
    vswhere = (
        Path(os.environ["ProgramFiles(x86)"])
        / "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    pattern = r"VC\Tools\MSVC\**\bin\Hostx64\x64\cl.exe"
    found = subprocess.run(
        [str(vswhere), "-products", "*", "-find", pattern],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout.splitlines()
    for path in found:
        if f"\\MSVC\\{linker_version}." in path:
            return path
    raise artifact.ArtifactError(f"no MSVC toolset {linker_version} in {found}")


def compiler_identity(compiler: str, exe: Path, report: dict[str, str]) -> dict:
    with pefile.PE(str(exe), fast_load=True) as pe:
        header = pe.OPTIONAL_HEADER
        linker = f"{header.MajorLinkerVersion}.{header.MinorLinkerVersion}"
    if compiler == "msvc":
        tool = find_msvc(linker)
        # Without arguments cl prints its version banner to stderr.
        text = subprocess.run([tool], capture_output=True, text=True, timeout=60).stderr
    else:
        tool = find_tool("gcc.exe", report)
        text = subprocess.run(
            [tool, "--version"], capture_output=True, text=True, timeout=60
        ).stdout
    return {
        "path": tool,
        "version": text.strip().partition("\n")[0].strip(),
        "linker_version": linker,
        "sha256": artifact.sha256(Path(tool).read_bytes()),
    }


def split(
    compiler: str, linked: Path, work: Path, out: Path, report: dict[str, str]
) -> dict:
    """Write test/ and truth/ and return the evidence that they match."""
    test_file = out / "test" / linked.name
    truth = out / "truth"

    if compiler == "msvc":
        # The folder depends on the Nuitka version. The GUID check below decides.
        found = sorted(work.rglob(f"{linked.stem}.pdb"))
        if len(found) != 1:
            raise artifact.ArtifactError(f"expected one PDB, found {found}")
        pdb = found[0]
        shutil.copyfile(linked, test_file)
        shutil.copyfile(pdb, truth / pdb.name)
        with pefile.PE(str(test_file)) as pe:
            in_exe = artifact.exe_pdb_guid(pe)
        in_pdb = artifact.pdb_guid(pdb.read_bytes())
        if in_exe != in_pdb:
            raise artifact.ArtifactError(f"PDB mismatch: {in_exe} and {in_pdb}")
        return {"method": "pdb-guid", "guid": in_pdb, "symbols": pdb.name}

    unstripped = truth / f"{linked.stem}.unstripped.exe"
    shutil.copyfile(work / f"{linked.stem}.linked.exe", unstripped)
    shutil.copyfile(linked, test_file)
    with pefile.PE(str(unstripped)) as before, pefile.PE(str(test_file)) as after:
        artifact.require_same_code(before, after)
    return {"method": "identical-code-and-data", "symbols": unstripped.name}


def keep_build_inputs(build_dir: Path, truth: Path) -> list[Path]:
    """Copy generated C code, constants and build reports. Returns C files."""
    target = truth / "build"
    target.mkdir()
    c_files = []
    for path in sorted(build_dir.iterdir()):
        if path.suffix in {".c", ".h", ".const", ".bin", ".txt", ".json"}:
            shutil.copyfile(path, target / path.name)
            if path.suffix == ".c":
                c_files.append(path)
    return c_files


def file_hashes(out: Path) -> dict[str, str]:
    return {
        path.relative_to(out).as_posix(): artifact.sha256(path.read_bytes())
        for path in sorted(out.rglob("*"))
        if path.is_file()
    }


def finish_onefile(sample: str, command: list[str], work: Path, out: Path) -> None:
    shutil.copyfile(work / f"{sample}.exe", out / "test" / f"{sample}.exe")
    manifest = {
        "sample": sample,
        "nuitka": importlib.metadata.version("nuitka"),
        "python": platform.python_version(),
        "command": [Path(command[0]).name, *command[1:]],
        "same_build": {"method": "onefile build without truth", "symbols": None},
        "files": file_hashes(out),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), "utf-8")
    print(json.dumps(manifest, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", required=True)
    parser.add_argument("--compiler", required=True, choices=("msvc", "mingw64"))
    parser.add_argument(
        "--mode",
        choices=("symbols", "plain", "onefile"),
        default="symbols",
        help="symbols: test file and truth; plain, onefile: normal user builds, MSVC only",
    )
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    options = parser.parse_args()

    if sys.platform != "win32":
        parser.error("the samples are Windows PE files, run this on Windows")
    if options.mode != "symbols" and options.compiler != "msvc":
        parser.error(f"--mode {options.mode} is for MSVC only")
    if not (SAMPLES / f"{options.sample}.py").is_file():
        parser.error(f"unknown sample {options.sample}")

    work, out = options.work.resolve(), options.out.resolve()
    work.mkdir(parents=True)
    (out / "test").mkdir(parents=True)
    (out / "truth").mkdir()

    environment = dict(os.environ)
    if options.compiler == "msvc" and options.mode == "symbols":
        environment["LDFLAGS"] = MSVC_LINK_FLAGS
    command = nuitka_command(options.sample, options.compiler, work, options.mode)
    subprocess.run(command, check=True, env=environment, timeout=3000)
    if options.mode == "onefile":
        finish_onefile(options.sample, command, work, out)
        return 0

    build_dir = work / f"{options.sample}.build"
    linked = work / f"{options.sample}.dist" / f"{options.sample}.exe"
    report = scons_report(build_dir)

    if options.mode == "plain":
        shutil.copyfile(linked, out / "test" / linked.name)
        same_build = {"method": "plain build without symbols", "symbols": None}
    else:
        same_build = split(options.compiler, linked, work, out, report)
    c_files = keep_build_inputs(build_dir, out / "truth")
    shutil.copyfile(
        work / "compilation-report.xml", out / "truth" / "compilation-report.xml"
    )

    test_file = out / "test" / linked.name
    image = test_file.read_bytes()
    # 2.8.10 writes __constants.bin, 4.4.4 writes blobs/__constant.bin.
    (blob_file,) = build_dir.rglob("__constant*.bin")
    shutil.copyfile(blob_file, out / "truth" / "build" / blob_file.name)
    names = artifact.body_names(c_files)
    symbols = b"" if options.mode == "plain" else (out / "truth" / same_build["symbols"]).read_bytes()
    leaked = artifact.names_present(names, image)
    if leaked:
        raise artifact.ArtifactError(f"symbols left in the test file: {leaked[:3]}")

    with pefile.PE(str(test_file)) as pe:
        if pe.FILE_HEADER.Machine != 0x8664:
            raise artifact.ArtifactError("the test file is not x86-64")
        blob = artifact.locate_blob(pe, image, blob_file.read_bytes())
        sections = artifact.loaded_sections(pe)

    manifest = {
        "sample": options.sample,
        "source_sha256": artifact.sha256(
            (SAMPLES / f"{options.sample}.py").read_bytes()
        ),
        "nuitka": importlib.metadata.version("nuitka"),
        "python": platform.python_version(),
        "compiler": options.compiler,
        "compiler_identity": compiler_identity(options.compiler, linked, report),
        "link_flags": environment.get("LDFLAGS", ""),
        "resource_mode": report.get("resource_mode", "not reported"),
        "command": [Path(command[0]).name, *command[1:]],
        "runner_image": os.environ.get("ImageOS", "")
        + " "
        + os.environ.get("ImageVersion", ""),
        "same_build": same_build,
        "sections": sections,
        "blob": blob,
        "function_bodies_in_c": len(names),
        "function_bodies_in_symbols": len(artifact.names_present(names, symbols)),
        "files": file_hashes(out),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), "utf-8")
    print(json.dumps({k: v for k, v in manifest.items() if k != "files"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
