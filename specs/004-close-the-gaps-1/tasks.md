# Tasks: Close the gaps to REA, part 1

## Phase 1: US1, traffic captures (P1)

- [x] T001 [US1] Tests and code: `src/recompadre/capture.py` reads a HAR and lists requests, with senders (FR-001, FR-002, SC-001)
- [x] T002 [US1] Tests: no planted secret appears; damaged files and Wireshark files are refused; limits are named (FR-003, FR-004, FR-005, SC-002, SC-005)
- [x] T003 [US1] `watch --capture` in `src/recompadre/cli.py`, help text, `docs/MANUAL.md`, `docs/MCP.md`, README list (FR-010)

## Phase 2: US2, page recordings (P2)

- [ ] T004 [US2] Tests and code: record a page's layout and accessibility tree in `src/recompadre/web.py` (FR-006)
- [ ] T005 [US2] Tests and code: compare two recordings (FR-007, SC-003)
- [ ] T006 [US2] CLI, MCP tool options, docs, README list (FR-010)

## Phase 3: US3, files and network of a program (P2)

- [ ] T007 [US3] Tests and code: hooks in `src/recompadre/live.js`, listing in `src/recompadre/live.py` (FR-008, FR-009, SC-004)
- [ ] T008 [US3] CLI, MCP tool options, docs, README list (FR-010)

## Phase 4: close

- [ ] T009 Security gate, review for excess, full tests on Windows and Linux
