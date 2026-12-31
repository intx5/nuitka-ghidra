# Security

## Reporting a problem

Please report security problems in private: open the **Security** tab of this repository and choose
**Report a vulnerability**. Do not open a public issue, and do not attach malware. A small file that you
made yourself, or the SHA-256 of a sample, is enough.

This is a spare-time project. There is no fixed time for an answer. Only the newest version gets fixes.

## What counts

The programs that this tool reads are expected to be hostile. These are security problems:

- a file that makes the tool run code, write files, open a connection or read other files
- text from a program that becomes a clickable link or an action in Ghidra, or that shows control or
  direction characters
- a file that uses memory or time far beyond the limits in `core/nuitka_constants/decoder.py`
- a changed file that gets a wrong name marked `CONFIRMED`

A wrong name marked `LIKELY` and a missing name are normal bugs.

## What the tool does and does not do

- It never runs the analyzed program, and it uses no debugger.
- It does not use `pickle`, `marshal`, `eval` or `exec`.
- It checks the bounds of every read and limits sizes and nesting. It stops at data that it does not know.
- It makes no network connections. Addresses in its summary and its bookmarks are written defanged.
  Comments of constants show them unchanged, as plain text.

It does not protect you from problems in Ghidra itself or in other programs that unpack onefile files. Analyze
malware in a virtual machine without network.
