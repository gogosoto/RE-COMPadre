# Implementation Plan: Wii and GameCube games, double-checked

**Branch**: `main` | **Date**: 2026-12-23 | **Spec**: [spec.md](./spec.md)

## Summary

`dol.py` reads a main game file, modules or a folder and lays them out as one program: an ELF view in the user's own folder. zword reads that view. `ppc.py` is our second reader: it reads the same view with Capstone, finds functions, calls and data references, and writes them into the raw index that native PC programs already use. So the existing commands and claims answer for console code. `emu.py` runs one function in Unicorn.

## Technical Context

**Language/Version**: Python 3.10+

**Primary Dependencies**: Capstone (already required). New and optional: `unicorn` (GPL-2.0), approved by the owner, as the extra `recompadre[emulate]`

**Storage**: the linked view and the index in the user's own folder, keyed by the fingerprint of the original files

**Testing**: pytest. A known C program built for PowerPC by zig, packed into `.dol` and `.rel` by the tests. Hand-assembled code for base registers and tables. Damaged copies of each

**Target Platform**: Windows, Linux, macOS

**Performance Goals**: SC-004

**Constraints**: nothing opened is run by the reader; emulation runs one function inside Unicorn only; no decrypting

## Constitution Check

| Principle | How this plan keeps it |
| --- | --- |
| I. Never claim more than was checked | A data claim is TRUE only when zword's C names the same address in the same function. Table jumps and absent modules are named |
| II. The bytes win | Our reader works from the bytes alone. A two-step address counts only when it is the same on every path |
| III. Every wrong answer becomes a test | Known program, plus one test per bug found on the way |
| IV. Text from a program is data | Names and strings pass through the same cleaning |
| V. Publish only measured numbers | Referee scores in `benchmarks/` |
| VI. Any system | CI on Windows and Linux; Unicorn has wheels for both |

No violations.

## Project Structure

```text
src/recompadre/dol.py      .dol, .rel and folders: sections, module references, the linked ELF view
src/recompadre/ppc.py      the program as an image; function starts; calls and data references; base registers
src/recompadre/emu.py      one function in Unicorn: run, results, changed memory
src/recompadre/index.py    build step chosen by processor; the query side is unchanged
src/recompadre/session.py  decoder, instruction notes and emulation chosen by processor
src/recompadre/claims.py   data claims on console code need the second reader
src/recompadre/cli.py      status, dec, selftest and run for console code
src/recompadre/plain.py    kind detection: .dol, .rel, game folder, PowerPC ELF
tests/test_wii.py, tests/fixtures/wii.c, tests/fixtures/wiibuild.py
benchmarks/wii/            referee script and results
```

## How the pieces answer

| Need | Who answers |
| --- | --- |
| function starts | ours: following the code from the entry, call targets and module entry points. zword: its own index. Self-test compares |
| calls | ours: the branch instruction's own bytes. zword: `callees`. `dec` compares, as on PC |
| reads, writes, taken addresses | ours: values of registers followed through each function, kept only when equal on every path. zword: the addresses in its C for that function |
| module references | the module's own relocation records, applied when the view is built. They are exact |
| emulation | Unicorn, one engine, said so in every answer |

## Commands

No new command. `init` also takes `.dol`, `.rel`, a game folder and a PowerPC ELF. `run`, `same` and the `emulate` claim use the optional emulator on console code.

## Complexity Tracking

| Choice | Reason |
| --- | --- |
| An ELF view of the game files | zword does not read `.dol` or `.rel`; one view lets both readers see the same linked bytes |
| One new optional package | zword cannot emulate PowerPC; writing an emulator is far more code and more mistakes |
| Register values followed on every path | A plain pairing of neighbours would report wrong addresses after a branch |
