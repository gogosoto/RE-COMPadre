# Tasks: Wii and GameCube games, double-checked

**Input**: spec.md, plan.md, research.md

## Phase 1: Setup

- [x] T001 Add the optional extra `emulate` (`unicorn`) to `pyproject.toml`, the test extra and `tests/constraints.txt`; name its license in `NOTICE` (FR-015)
- [x] T002 [P] Fixtures: `tests/fixtures/wii.c` with known functions, and `tests/fixtures/wiibuild.py` that builds it for PowerPC and packs a `.dol` and a `.rel`

## Phase 2: Foundations

- [x] T003 `src/recompadre/dol.py`: read `.dol`, `.rel` and folders, apply module references, write the linked ELF view (FR-001, FR-002, FR-003, FR-016, FR-018)
- [x] T004 `src/recompadre/ppc.py`: the image, sections, strings, pointers (FR-005, FR-017)
- [x] T005 Kind detection and the refusal of disc images in `src/recompadre/plain.py` (FR-001, FR-004)

## Phase 3: US1, open a game's code (P1)

- [x] T006 [US1] Tests and code: function starts and the build step in `src/recompadre/index.py` (FR-006)
- [x] T007 [US1] Tests and code: decoder, notes, `dec`, `asm`, `at`, `functions`, `strings`, `status` in `src/recompadre/session.py` and `src/recompadre/cli.py` (FR-009, FR-012)
- [x] T008 [US1] Tests: main file plus module as one program; a module alone; damaged files (FR-002, FR-003, FR-018, SC-006)

## Phase 4: US2, two readers (P1)

- [x] T009 [US2] Tests and code: calls, jumps between functions, `callers`, `callees`, `path` (FR-006, FR-009)
- [x] T010 [US2] Tests and code: data references on every path, base registers, `xrefs` (FR-007, FR-008)
- [x] T011 [US2] Tests and code: claims and `draft` with the second reader in `src/recompadre/claims.py` (FR-010)
- [x] T012 [US2] Tests and code: `selftest` for console code (FR-011, SC-003)

## Phase 5: US3, emulation (P2)

- [x] T013 [US3] Tests and code: `src/recompadre/emu.py`, `run`, the `emulate` claim (FR-013, FR-014, SC-005)
- [x] T014 [US3] Tests and code: `same` on console code and across processors (FR-013)

## Phase 6: US4, proof and finish

- [ ] T015 [US4] Referee benchmark in `benchmarks/wii/` and its numbers in `benchmarks/README.md` (FR-019, SC-001, SC-002, SC-004)
- [x] T016 README, `docs/MANUAL.md`, `docs/MCP.md`, `skills/recompadre/SKILL.md`, help text (FR-020)
- [x] T017 Security gate, review for excess, full tests on Windows and Linux
- [x] T018 `save DIR` on native programs: every function as C with what was checked, calls and strings, in `src/recompadre/export.py` (asked for after the plan: "lets go for a full decompile")
