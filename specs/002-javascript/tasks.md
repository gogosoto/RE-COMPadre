# Tasks: JavaScript apps and websites

**Input**: spec.md, plan.md, research.md

## Phase 1: Setup

- [X] T001 Add `tree-sitter` and `tree-sitter-javascript` to `pyproject.toml` and `tests/constraints.txt`
- [X] T002 [P] Fixtures in `tests/fixtures/js/`: small sources with known calls, bundled by webpack, esbuild, Browserify, Metro-style, Parcel-style and Turbopack-style; a tiny Electron app

## Phase 2: Foundations

- [X] T003 Containers, limits and safe paths in `src/recompadre/js.py`: file, folder, ASAR, zip (FR-001, FR-002, FR-011, FR-024)
- [X] T004 Functions, scopes, resolved calls, texts and writes in `src/recompadre/js.py`, saved as JSON (FR-005)
- [X] T005 Kinds and glue in `src/recompadre/plain.py`, folder fingerprints in `src/recompadre/project.py` (FR-004)

## Phase 3: US1, read squashed code (P1)

- [X] T006 [US1] Tests and code: modules of each bundler (FR-003, SC-001)
- [X] T007 [US1] Tests and code: readable form and its check in `src/recompadre/jsread.py` (FR-006, FR-007, FR-023)
- [X] T008 [US1] Tests and code: source maps (FR-008)
- [X] T009 [US1] Tests and code: `save` (FR-011, FR-012)

## Phase 4: US2 and US3, maps (P1, P2)

- [X] T010 [US2] Tests and code: `map`, channels, windows, exposed functions, `path` across messages (FR-009, FR-010)
- [X] T011 [US2] Tests and code: fuses and declared fingerprints (FR-013)
- [X] T012 [US3] Tests and code: pages and addresses in `map` (FR-009)

## Phase 5: US4, live pages (P1)

- [X] T013 [US4] Tests first: with the switch off every request is refused (FR-015, SC-005)
- [X] T014 [US4] Browser, WebSocket client, join and close in `src/recompadre/web.py` (FR-014)
- [X] T015 [US4] Requests with their function, log, errors, steps, saved scripts (FR-016, FR-017, FR-018)
- [X] T016 [US4] What did that, and inputs of a function (FR-019, FR-020, SC-006)

## Phase 6: US5, US6, US7

- [X] T017 [US5] Tests and code: `diff` without squashed names (FR-021)
- [X] T018 [US6] Tests and code: `src/recompadre/wasm.py` (FR-022)
- [X] T019 [US7] Tests and code: `.jsc` header and texts

## Phase 7: Proof and finish

- [X] T020 Score against originals, and the race with REA, in `benchmarks/` (SC-001, SC-002, SC-003, SC-004)
- [X] T021 README, `skills/recompadre/SKILL.md`, help text
- [X] T022 Security gate, review for excess, full tests on Windows and Linux
