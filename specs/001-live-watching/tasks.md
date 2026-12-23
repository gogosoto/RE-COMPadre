# Tasks: Watch programs while they run

**Input**: spec.md, plan.md, research.md

## Phase 1: Setup

- [ ] T001 Add the `live` extra to `pyproject.toml`, `tests/constraints.txt` and the test extra; ship `live.js` as package data
- [ ] T002 [P] Write `tests/fixtures/loop.c`: known calls, a table call, a global with two writers, a busy function, a command read from a file, and a function that patches itself

## Phase 2: Foundations (block every story)

- [ ] T003 [US6] Tests in `tests/test_live.py`: with the switch off every agent request is refused; a project file that claims "on" changes nothing (FR-012, FR-013, SC-004)
- [ ] T004 [US6] The switch in `src/recompadre/live.py`, `config live on|off` in `src/recompadre/cli.py`, the lock in `src/recompadre/mcp.py` (FR-012, FR-013)
- [ ] T005 Start, join, fingerprint check, output to a file, and letting go in `src/recompadre/live.py` (FR-001, FR-004, FR-007, FR-015)

## Phase 3: US1, see a function run (P1)

- [ ] T006 [US1] Tests: counts, values, callers, a million calls, still running afterwards, wrong file refused (SC-001, SC-003, SC-005)
- [ ] T007 [US1] Counters and samples in `src/recompadre/live.js`; the answer in `src/recompadre/live.py`; `watch` and `programs` in `src/recompadre/cli.py` (FR-002, FR-003, FR-011, FR-014, FR-016, FR-021)

## Phase 4: US7, what did that? (P1)

- [ ] T008 [US7] Tests: the action's functions are listed, the ordinary ones are not
- [ ] T009 [US7] Probes and the two moments in `live.js` and `live.py` (FR-017, FR-021)

## Phase 5: US2, US3, US4 (P2)

- [ ] T010 [US2] Tests and code: hidden calls recorded and shown by `callers` and `callees` (FR-005, FR-006)
- [ ] T011 [US3] Tests and code: `watch --writes` (FR-008)
- [ ] T012 [US4] Tests and code: `--keep` and `watched` in `mcp.py` and `live.py` (FR-009)

## Phase 6: US8, US9 (P2) and US5 (P3)

- [ ] T013 [US8] Tests and code: `seen` in `claims.py`, real inputs in `versions.py`, live lines in `draft` (FR-018, FR-019)
- [ ] T014 [US9] Tests and code: running code compared with the file (FR-020)
- [ ] T015 [US5] Tests and code: `watch --script` (FR-010)

## Phase 7: Finish

- [ ] T016 Try it on a real open-source app and record the numbers (SC-002)
- [ ] T017 README, `skills/recompadre/SKILL.md`, limits and warnings
- [ ] T018 Security gate, review for excess, full tests on Windows and Linux

## Order

Phases 1 and 2 first. Phase 3 next, because the rest reuses its counters. Phases 4 to 6 can follow in any order.
