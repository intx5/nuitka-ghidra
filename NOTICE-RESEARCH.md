# Research notes and third-party boundaries

## Nuitka

The source of 2.8.10 (Apache-2.0) and 4.4.4 (AGPL-3.0) was read to learn the
format. FORMAT.md describes it in our own words. No code was copied.

## disrobe

Its license restricts use for competing development (clauses 4.6 and 4.7).

**Seen, before that clause was read (2026-12-29):**

- the list of files in its repository, and the main lines of its README
- LICENSE and LICENSING.md
- `docs/src/integrations/editor-plugins.md` and `plugins/ghidra/README.md`. The
  latter describes how the plugin is split into a parser and an applier, and names
  the report formats it accepts
- function signatures and field names from a text search of
  `plugins/ghidra/disrobe_import.py`
- the help text and one schema line of its Nuitka command-line source file

Text searches over a few more of its files, including parts of its Nuitka pass,
showed no content.

**Not seen:** its code for decoding Nuitka constants.

**Stopped:** reading ended when the clause was found. The program was never run, and
all local copies were deleted the same day. It will not be opened, run or used in
tests again.

This project's split into a core and a Ghidra part was in the project brief before
any of this was read.

## nuitka-recover

MIT license, for Binary Ninja. It may be used in tests as a second opinion only. The
reference is always our own build with symbols.

## binuitka

It has no license, so nothing from it is used.

## Tools that extract onefile programs

Read and tried on 2026-12-30 to recommend one in docs/ONEFILE.md: tocorator (`3852d83`),
nuitka-extractor (`a0a50f9`) and the file `onefile.py` of nuitka-decompiler (`141a029`), all MIT. No code was copied.

This project got its own unpacker on 2026-12-31. It was written from the format that the source of Nuitka shows
and from our two onefile programs. The code of these tools was not opened again for it.

## Check for copied code

On 2026-12-30 every run of 14 tokens in this repository was looked up in the sources of Nuitka 2.8.10
and 4.4.4, nuitka-recover, binuitka and nine other public Nuitka tools. Runs with fewer
than five different names were ignored. `core/` and `ghidra/` had no match. The tests had only common
Python phrases, such as the setup of `argparse`. disrobe was not part
of the check, because it is not opened again.

On 2026-12-31 the new unpacker and the changed parts of `ghidra/` and their tests were compared in the same way
with the two versions of Nuitka only. There was no match.
