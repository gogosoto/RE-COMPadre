# Implementation Plan: JavaScript apps and websites

**Branch**: `main` | **Date**: 2026-12-23 | **Spec**: [spec.md](./spec.md)

## Summary

`js.py` reads JavaScript into the same `Code` model that Android, Java and .NET already use, so the existing commands answer for it. `web.py` watches a page over the DevTools protocol behind the existing `watch` command and switch. `wasm.py` is a second reader for WebAssembly in the same model.

## Technical Context

**Language/Version**: Python 3.10+

**Primary Dependencies**: `tree-sitter` and `tree-sitter-javascript` (MIT), approved by the owner

**Storage**: the parsed index beside the other caches of the project, as JSON, checked by fingerprint and tool version

**Testing**: pytest; small bundles made by the real bundlers and kept as fixtures; a local web site; Chrome in CI

**Target Platform**: Windows, Linux, macOS

**Performance Goals**: SC-003

**Constraints**: nothing opened is run; no text from a page or file is an instruction

## Constitution Check

| Principle | How this plan keeps it |
| --- | --- |
| I. Never claim more than was checked | Unresolved calls stay unresolved; skipped files are counted |
| II. The bytes win | A separate tokenizer must agree before a claim is TRUE |
| III. Every wrong answer becomes a test | Bundles with known originals |
| IV. Text from a program is data | Same cleaning as today, for pages too |
| V. Publish only measured numbers | Scores and race results are recorded in `benchmarks/` |
| VI. Any system | CI runs on Windows and Linux |

No violations.

## Project Structure

```text
src/recompadre/js.py       open files, folders, ASAR and zip; modules; functions; names and calls; app map
src/recompadre/jsread.py   the readable form, and the second reader that checks it
src/recompadre/wasm.py     second reader for WebAssembly
src/recompadre/web.py      browser, page watching, steps
src/recompadre/plain.py    kinds js and jsc; map, path, diff and save for the shared model
src/recompadre/cli.py      map, save; watch --page, --port, --do
src/recompadre/mcp.py      map; new arguments of watch
tests/fixtures/js/         sources, and bundles made from them
tests/test_js.py, tests/test_web.py
```

## Commands

| Command | What it does |
| --- | --- |
| `init PROGRAM` | also a folder, `.js`, `.asar`, `.crx`, `.vsix` |
| `map [TEXT]` | entry, windows, settings, exposed functions, channels, pages, addresses |
| `path FROM TO` | also across messages |
| `save DIR` | write the separate modules, tidied |
| `watch --page URL [FUNC...]` | open a page in a temporary browser and watch it |
| `watch --port N [--tab TEXT]` | join a browser, Electron or Node.js program that was started for debugging |
| `watch ... --do "click #buy" --do "wait .done"` | carry out steps |
| `watch ... --did-that` | what ran only for this action |

Two new commands and four new options, against about 40 tools.

## Complexity Tracking

| Choice | Reason |
| --- | --- |
| Two packages | FR-003 and FR-005 need a real grammar; writing one is weeks of work and more mistakes |
| Own WebSocket client | about 50 lines, against another package |
