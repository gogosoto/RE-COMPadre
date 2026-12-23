# Implementation Plan: Watch programs while they run

**Branch**: `main` | **Date**: 2026-12-23 | **Spec**: [spec.md](./spec.md)

## Summary

One new module starts or joins a program through Frida, collects counts, samples, callers, hidden calls and writes, and lets the program go safely. What it learns is saved beside the raw index of that exact file. `callers`, `callees`, `claim`, `draft` and `same` read it from there. Agents reach it through three tools that stay locked until a person opens them.

## Technical Context

**Language/Version**: Python 3.10+, a short script and C callbacks that run in the target

**Primary Dependencies**: Frida 17, optional (`recompadre[live]`)

**Storage**: `.recompadre/<fingerprint>/live.json` per program file; the switch in the user's cache folder

**Testing**: pytest with programs built by zig, on Windows and Linux in CI

**Target Platform**: 64-bit x86 Windows and Linux

**Project Type**: command-line tool and MCP server

**Performance Goals**: first live call within 5 seconds; a million calls counted in full; a few thousand functions armed in seconds

**Constraints**: never close the program; an agent can do nothing until a person switches it on

**Scale/Scope**: one program per watch

## Constitution Check

| Principle | How this plan keeps it |
| --- | --- |
| I. Never claim more than was checked | "Not seen" is never "never"; skipped functions and dropped samples are counted |
| II. The bytes win | Live calls are listed apart from file-proved ones; memory is compared with the file |
| III. Every wrong answer becomes a test | Known programs with known calls, writers and hidden targets |
| IV. Text from a program is data | All text from the target goes through the same cleaning as today |
| V. Publish only measured numbers | README numbers come from the recorded test on a real app |
| VI. Any system | CI runs the live tests on Windows and Linux |

No violations.

## Project Structure

```text
src/recompadre/live.py     start or join, collect, let go, save, switch
src/recompadre/live.js     the script that runs inside the program
src/recompadre/cli.py      watch, watched, programs, config live on|off; live rows in callers and callees
src/recompadre/claims.py   seen A -> B
src/recompadre/versions.py real inputs first in compare(); live claims in draft()
src/recompadre/mcp.py      three tools behind the switch
tests/fixtures/loop.c      a program with known live behaviour
tests/test_live.py
```

**Structure Decision**: One module, one script. The existing commands gain rows, not new siblings.

## Commands

| Command | What it does |
| --- | --- |
| `watch FUNC...` | calls, values, callers and hidden calls of these functions |
| `watch --writes ADDR` | which code changes this address |
| `watch --did-that` | which functions ran only during an action |
| `watch --script FILE` | run your own script inside the program |
| `--pid N`, `--program FILE`, `--with "ARGS"` | join a running program, or start another one, with arguments |
| `watched [--stop]` | what an open watch has seen since the last question (agents) |
| `programs [TEXT]` | running programs |
| `config live on` or `off` | may agents watch in this project |

## Complexity Tracking

None.
