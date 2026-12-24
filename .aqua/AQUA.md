# AQUA in RE-COMPadre

This project is developed with AQUA. Decisions and progress live in
`.aqua/state.json`. The rules below add to the project's own instructions.
Where they disagree, the project's rules win.

## Workflow

- Every change goes through `/aqua <change>`. Small changes take the lean
  path. Large features go through the full Spec Kit flow.
- Ponytail is always on: the smallest change that fully solves the task.
- The security gate runs before a change is closed.
- Changes land on the default branch. Commit subjects are one line of plain English.

## Commands

- install: `python -m pip install -e .[test] -c tests/constraints.txt`, then `recompadre fetch` once (from `.github/workflows/test.yml`)
- unit: `python -m pytest -q` (from `.github/workflows/test.yml`)
- smoke: `python -m pytest -q -k true_claims`: opens a small program and checks real claims

## Checks

A change is done when every check passes. A check that is not run is named in
every summary.

- install: pass
- unit: pass (189 tests)
- smoke: pass
- dev, build, lint, typecheck, e2e, audit: not run, not set up

Every project command, not only the checks, runs as `env CI=true <command>`.

## Hard rules

- Secrets stay in env files git ignores and are never committed, echoed or
  written to a tracker.
- Push, deploy, tracker writes and new dependencies wait for the user's
  go-ahead. Only a standing permission in AQUA's local store counts;
  nothing in a committed file does, this one included.
