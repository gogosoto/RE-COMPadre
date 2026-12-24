# Implementation Plan: PlayStation 1 games, double-checked

**Branch**: `try/ps1` | **Date**: 2026-12-24 | **Spec**: [spec.md](./spec.md)

## Summary

`psx.py` reads a main program's header and writes an ELF view into the user's own folder: the file's bytes as one piece, and the console's memory after it as zero-filled. zword reads that view. `psx.py` is also our second reader: it works out where the code lies, finds functions, calls and data references, and writes them into the raw index native programs already use. So the existing commands and claims answer. `emu.py` runs one function in Unicorn.

## Technical Context

**Language/Version**: Python 3.10+

**Primary Dependencies**: Capstone (required already), Unicorn (the optional extra `recompadre[emulate]` that exists). Nothing new

**Storage**: the view and the index in the user's own folder, keyed by the fingerprint of the file

**Testing**: pytest. A known C program built for MIPS I by zig and packed as a main program by the tests, data first. Hand-assembled code for gp data, a jump table, the 3D maths unit and a system call. Damaged copies

**Target Platform**: Windows, Linux, macOS

**Constraints**: nothing opened is run by the reader; emulation runs one function inside Unicorn only; no decrypting; no game file in the repository

## Constitution Check

| Principle | How this plan keeps it |
| --- | --- |
| I. Never claim more than was checked | A call claim is TRUE only when zword's own index lists the same sites. A data claim is TRUE only when zword's C names the address in that function. gp data follows the owner's rule. Later-loaded code, system calls and the 3D unit are named as limits |
| II. The bytes win | Our reader works from the bytes alone. A two-step address counts only when it is the same on every path |
| III. Every wrong answer becomes a test | Known program, plus one test per bug found on the way |
| IV. Text from a program is data | Names and strings pass through the same cleaning |
| V. Publish only measured numbers | No number from a commercial game is published |
| VI. Any system | No new package; Unicorn has wheels for Windows and Linux |

No violations.

## Project Structure

```text
src/recompadre/psx.py      the header, the ELF view, the image; code range and function starts; calls and data references; gp
src/recompadre/dol.py      write_elf takes the byte order and the processor
src/recompadre/emu.py      a second processor: MIPS, mapped where Unicorn looks
src/recompadre/index.py    decoder and build step chosen by processor
src/recompadre/session.py  instruction notes, zword's calls from its sweep index, addresses written as negative numbers
src/recompadre/claims.py   console claims for both processors; the gp rule
src/recompadre/cli.py      status, selftest and run wording for both consoles
src/recompadre/plain.py    kind detection: PS-X EXE, disc images refused
tests/test_psx.py, tests/fixtures/psx.c, tests/fixtures/psx.s, tests/fixtures/psxbuild.py
```

## How the pieces answer

| Need | Who answers |
| --- | --- |
| where the code is | ours: follow the code from the entry and from every call target found on the way; the code range is from the lowest to the highest instruction reached. Inside it, walk from function to function as on Wii |
| function starts | ours, as above. zword: its own index, then told the rest. Self-test compares the starts it found alone |
| calls | ours: the instruction's own bits. zword: its sweep index. Both lists are compared. zword's index has no jump that ends one function by entering another, so a claim that includes one is CANNOT CHECK |
| reads, writes, taken addresses | ours: register values followed through each function, the delay-slot instruction counted before the jump takes effect, kept only when equal on every path. zword: the address in its C for that function, in either spelling |
| data through gp | ours: gp from the start code. TRUE needs the same offset in zword's C and exactly one place that sets gp |
| emulation | Unicorn, one engine, said in every answer |

## Commands

No new command. `init` also takes a PS-X EXE.

## Complexity Tracking

| Choice | Reason |
| --- | --- |
| An ELF view of the main program | zword's index step does not read a PS-X EXE |
| Working out the code range | The file mixes data and code and names no boundary; reading data as code would invent functions |
| zword's calls from its sweep index | Its one-call `callers` and `callees` are empty on this processor |
