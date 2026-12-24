# Implementation Plan: Close the gaps to REA, part 1

**Spec**: [spec.md](spec.md)

## Summary

Three parts, each landing by itself with its tests: (1) `watch --capture FILE.har`, (2) `watch --page ADDRESS --record FILE` and `watch --compare OLD NEW`, (3) `watch --uses` on native programs.

## Technical Context

Python 3.10+, no new dependency. Part 1 is plain JSON reading. Part 2 uses the DevTools link in `web.py` (`DOMSnapshot.captureSnapshot`, `Accessibility.getFullAXTree`). Part 3 adds hooks to `live.js` on the system's open and connect functions, through Frida.

## Design

- **`src/recompadre/capture.py`** (new): reads a HAR, returns requests in the shape `web.Watch` already prints, and prints them with `web.hide`, `web.shape` and `web.Names`. Names come from the project when the script in the capture is byte-for-byte the project's file, otherwise from reading the script in the capture, otherwise from the capture's own function name.
- **`cli.py`**: `watch --capture FILE`. It opens nothing and runs nothing, so it needs no live lock.
- **`web.py`** (part 2): `record(path)` writes one JSON file; `compare(a, b)` matches elements by their path of roles and names.
- **`live.js`, `live.py`** (part 3): hooks that send only the name and the caller; the count and the listing reuse the existing watch output.
- Limits: capture file size, number of requests listed, number of elements recorded. Each limit that is reached is named in the answer.

## Security

Captures hold cookies, tokens and passwords. Nothing from headers, cookies or bodies is printed or saved; addresses go through `web.hide`; bodies only through `web.shape` (field names). Text from a capture is data from outside: it is cleaned before printing. File and network recording stays behind the live lock.

## Testing

Each part has a fixture with known answers: a HAR built in the test, a page served by the test, the existing loop program extended with one file and one connection.
