# Tasks: PlayStation 1 games, double-checked

**Input**: spec.md, plan.md, research.md

## Phase 1: Setup

- [x] T001 [P] Fixtures: `tests/fixtures/psx.c` and `tests/fixtures/psx.s` with known functions, and `tests/fixtures/psxbuild.py` that builds them for MIPS I and packs a main program with its data first (FR-021)

## Phase 2: Foundations

- [x] T002 `src/recompadre/dol.py`: `write_elf` takes the byte order and the processor; Wii tests still pass (SC-006)
- [x] T003 `src/recompadre/psx.py`: read the header, refuse damaged files, write the view with the memory after the file (FR-001, FR-004, FR-017, FR-019)
- [x] T004 Kind detection and the refusal of disc images in `src/recompadre/plain.py` (FR-001, FR-002)

## Phase 3: US1, open a main program (P1)

- [x] T005 [US1] Tests and code: the code range and function starts in `src/recompadre/psx.py`, the build step in `src/recompadre/index.py` (FR-005, FR-008)
- [x] T006 [US1] Tests and code: decoder, instruction notes, `dec`, `asm`, `functions`, `strings`, `status` in `src/recompadre/session.py` and `src/recompadre/cli.py` (FR-003, FR-009, FR-013, FR-018)
- [x] T007 [US1] Tests: damaged and cut-off files, a disc image, a file that claims to lie outside the console's memory (FR-002, FR-019, SC-005)

## Phase 4: US2, two readers (P1)

- [x] T008 [US2] Tests and code: calls and jumps between functions; zword's calls from its sweep index; `callers`, `callees` (FR-005, FR-009, FR-010)
- [x] T009 [US2] Tests and code: data references on every path with delay slots, gp, `xrefs` (FR-006, FR-007)
- [x] T010 [US2] Tests and code: claims with the second reader and the gp rule in `src/recompadre/claims.py` (FR-010, FR-011)
- [x] T011 [US2] Tests and code: `selftest` (FR-012, SC-003)
- [x] T012 [US2] Test: calls and data references against the linker's records (SC-001, SC-002)

## Phase 5: US3, emulation (P2)

- [x] T013 [US3] Tests and code: MIPS in `src/recompadre/emu.py`, `run`, the `emulate` claim, `same` (FR-014, FR-015, FR-016, SC-004)

## Phase 6: US4, the whole program, and finish

- [x] T014 [US4] Test and code: `save DIR` on a main program (FR-009, FR-013)
- [x] T015 README, `docs/MANUAL.md`, `docs/MCP.md`, `skills/recompadre/SKILL.md`, `NOTICE`, help text (FR-020)
- [x] T016 Security gate, review for excess, full tests (SC-006)
