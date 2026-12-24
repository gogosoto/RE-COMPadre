# Feature Specification: JavaScript apps and websites

**Feature Directory**: `specs/002-javascript`

**Created**: 2026-12-23

**Status**: Ready for planning

**Input**: "JavaScript apps and websites: every job REA does for them, in far fewer commands. Desktop apps, website code, live pages, WebAssembly and compiled JavaScript. Splitting squashed code is built in and works on every system. An agent may watch and click on a live page once the owner switched live watching on."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Read squashed code (Priority: P1)

A person opens a JavaScript file, a folder, a packed desktop app or a browser extension. Files that a bundler glued together are taken apart again. Each function can be found, read in a tidy form, and followed to its callers.

**Why this priority**: Everything else builds on it.

**Independent Test**: Squash open-source code with four common bundlers, open the result, and compare modules, functions and calls with the originals.

**Acceptance Scenarios**:

1. **Given** a bundle from webpack, esbuild, Browserify, Metro, Parcel or Turbopack, **When** it is opened, **Then** its modules are listed, each with its own functions.
2. **Given** a squashed function, **When** it is shown, **Then** it is laid out over lines, with squashed shorthand written in full, and no call, text or write is lost. If one is, the plain original is shown instead, with a warning.
3. **Given** a source map is beside the code or inside it, **Then** the original file, line and name are shown too.
4. **Given** a call whose target is decided at run time, **Then** it is not presented as resolved.
5. **Given** broken or unfinished code, **Then** what could be read is shown and the bad places are counted.

---

### User Story 2 - Map a desktop app (Priority: P1)

A person opens an Electron app. They see where it starts, its windows and their safety settings, what the page side may ask of the system side, and can follow one feature from a button to the code that does the work.

**Independent Test**: In an app with a known message between page and system, ask for the path from the sender to the system call and find every step.

**Acceptance Scenarios**:

1. **Given** an app folder or its packed code file, **Then** the start file, windows, preload scripts, exposed functions, message channels and native add-ons are listed.
2. **Given** a sender and a handler with the same literal channel, **Then** `callers`, `callees` and `path` cross between them and mark the step as a message.
3. **Given** a channel name that is worked out while running, **Then** it is listed as unknown, not guessed.
4. **Given** the app's own program file, **Then** its built-in switches (fuses) are shown, and packed files are compared with the fingerprints the app declares.

---

### User Story 3 - Find a site's pages and addresses (Priority: P2)

`map` lists the pages and the web addresses that the code mentions, with the function that uses each, and never says that one is reachable.

---

### User Story 4 - Watch a live page (Priority: P1)

A person opens a page in a separate temporary browser, or joins one that is already open for debugging. They see what it loads, sends and logs, and which function sent each request.

**Independent Test**: A local test site with a known button that runs known functions and sends a known request.

**Acceptance Scenarios**:

1. **Given** a web address, **When** it is watched, **Then** requests are listed with method, status and the function that started them.
2. **Given** a list of steps such as click, type and wait, **Then** they are carried out in order and each result is reported.
3. **Given** a quiet moment and then one action, **Then** the functions that ran only for that action are listed.
4. **Given** a function name, **Then** each run is shown with its inputs and callers, without pausing the page.
5. **Given** watching ends, **Then** our own temporary browser is closed and removed, and a browser we only joined is left as it is.
6. **Given** a live page, **Then** its scripts can be saved to a folder and opened like any other program.
7. **Given** a Node.js or Electron program that was started for debugging, **Then** it can be joined the same way.

---

### User Story 5 - Compare two versions (Priority: P2)

`diff` pairs functions by their shape and texts, never by their squashed names, and lists what changed.

---

### User Story 6 - WebAssembly, read twice (Priority: P2)

Functions, imports, exports, names, texts and callers of a WebAssembly file are answered by a second reader, and claims about them can be checked.

---

### User Story 7 - Compiled JavaScript files (Priority: P3)

A V8 code file (`.jsc`) shows its header and the texts inside, and says that it is not decompiled.

### Edge Cases

- A packed file that names a path outside its own folder, or a size larger than the file: refused.
- A link inside a folder that leads out of it is not followed.
- Files over 64 MB, or a file that is one deep nest of brackets: refused or read in part, never a crash.
- The same channel handled in two places: both are listed, none is chosen.
- `node_modules` is counted but not read unless it is asked for.
- The page tries to look like an instruction to an agent, or to break the terminal.
- The page never finishes loading: the wait ends and says so.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The tool MUST open a JavaScript file, a folder, an ASAR archive, a browser extension or zip with JavaScript in it, and an Electron app folder.
- **FR-002**: The tool MUST never run the code it opens, except on a page a person asked to watch.
- **FR-003**: The tool MUST take apart bundles from webpack 4 and 5, esbuild, Browserify, Metro, Parcel and Turbopack without another program.
- **FR-004**: `functions`, `dec`, `callers`, `callees`, `xrefs`, `strings`, `path`, `claim`, `check`, `draft`, `diff`, `status` and `selftest` MUST work on JavaScript.
- **FR-005**: A call MUST be shown as resolved only when the name leads to one declaration that is never given another value.
- **FR-006**: The readable form MUST be checked for lost calls, texts and writes, and replaced by the original text when something is missing.
- **FR-007**: A second reader, written separately, MUST check the calls and texts of a function before a claim about it is TRUE.
- **FR-008**: Source maps beside or inside the code MUST be used, and never fetched from elsewhere without being asked.
- **FR-009**: `map` MUST show an app's entry, windows, settings, exposed functions, channels, native add-ons, pages and addresses, and what it could not work out.
- **FR-010**: Message channels MUST join sender and handler only when both names are literal and equal.
- **FR-011**: Every file path from an archive or map MUST be treated as text, and nothing MUST be written outside the folder a person chose.
- **FR-012**: `save DIR` MUST write the separate, readable modules into a new or empty folder.
- **FR-013**: The tool MUST read Electron fuses and compare packed files with the declared fingerprints.
- **FR-014**: The tool MUST watch a page in a temporary browser of its own, or join one that listens on this computer only.
- **FR-015**: An agent's request to watch, click or join MUST be refused until a person switched live watching on for the project.
- **FR-016**: Watching MUST list requests with the function that started them, messages the page logs, and errors.
- **FR-017**: Watching MUST be able to click, type, press keys, wait, and open an address, and MUST report each step.
- **FR-018**: Values of cookies, login headers and saved data MUST NOT be shown or stored; their names may be.
- **FR-019**: The tool MUST list functions that ran only during one action on a page.
- **FR-020**: The tool MUST show inputs and callers of a chosen function on a page.
- **FR-021**: `diff` MUST pair functions of two versions without using squashed names, and say what it could not pair.
- **FR-022**: WebAssembly answers MUST come from two readers where zword can read the file.
- **FR-023**: Text from a program or page MUST be cleaned for display and marked as data.
- **FR-024**: Unreadable, skipped and too-large files MUST be counted and named.

### Key Entities

- **Asset**: one file of the app, with its fingerprint.
- **Module**: one original file, either an asset or a part of a bundle.
- **Function**: a name, a place in an asset, and the module it is in.
- **Use**: a call, text, new object, write or message in a function, with its exact place.
- **Page watch**: a browser we own or joined, and what it has done since the last question.

## Success Criteria *(mandatory)*

- **SC-001**: On open-source code squashed by webpack, esbuild and Browserify, at least 99% of modules are found, and no invented ones.
- **SC-002**: Of the calls presented as resolved, at least 99% lead to the right original function.
- **SC-003**: A 7 MB squashed file opens in under 30 seconds the first time, and later answers take under 1 second with an agent connected.
- **SC-004**: On the same real open-source apps, the first answer comes sooner than REA's.
- **SC-005**: With the switch off, no agent request can open, join or click a page.
- **SC-006**: Every functions-that-ran answer on the test site names the known functions and none of the ordinary ones.

## Assumptions

- The person may study the program and use the site; the tool does not log in, bypass a wall, or solve a human check.
- Chrome, Chromium or Edge is installed when a page is watched; the tool does not download a browser.
- Scope-hoisted bundles (Rollup, and most esbuild ES modules) keep no module borders. Their functions are read, and the missing borders are stated.
- Hermes bytecode and Android are part of the next feature.
