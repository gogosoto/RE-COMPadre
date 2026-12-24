# Feature Specification: Close the gaps to REA, part 1

**Feature**: `004-close-the-gaps-1`  **Created**: 2026-12-24  **Status**: In progress

REA can do three things today that RE-COMPadre cannot. This feature builds them.

## User Scenarios & Testing

### User Story 1 - Read a traffic capture made by another tool (P1)

A person has a capture file from their browser or a proxy tool. They want to see what was sent, where to, and which function sent it, in the same form as a live watch.

**Independent test**: give a capture with a known script and a known request. The answer names the request, the names of the fields it sends, and the function that sent it.

1. **Given** a HAR file, **When** the person runs `watch --capture FILE`, **Then** every request is listed with method, address, result and kind, and the names of what it sends.
2. **Given** a capture that holds the script and the call stack of a request, **When** it is read, **Then** the request is tied to the function that sent it, by the same naming a live watch uses.
3. **Given** a capture with cookies, passwords in addresses and long keys, **When** it is read, **Then** none of those values appear in the answer.
4. **Given** a damaged file or a Wireshark file, **When** it is read, **Then** the tool refuses with a plain reason and does not crash.

### User Story 2 - Record a page's layout and accessibility tree, and compare two recordings (P2)

A person wants to keep what a page looked like to a user and to a screen reader, and later see what changed.

**Independent test**: record a known page, change one element, record again, compare. The comparison names exactly that element.

1. **Given** a page, **When** the person records it, **Then** a file holds its elements with place and size, and its accessibility tree with roles and names.
2. **Given** two recordings, **When** they are compared, **Then** added, removed, moved and renamed elements are listed, and nothing else.

### User Story 3 - Record the files and network connections a program uses (P2)

A person watches a native program and wants to know which files it opens and which hosts it connects to, and which function did it.

**Independent test**: a known program opens one known file and connects to one known local port. Both are listed with the function that did it.

1. **Given** a running or newly started program, **When** it is watched with the files and network option, **Then** each file opened and each connection made is listed once with a count, and with the function it came from.
2. **Given** the recording, **Then** only names are kept: paths, hosts and ports. The bytes read, written or sent are never kept.

### Edge Cases

- A capture larger than the limit; a capture with tens of thousands of requests; a request with no call stack; a script that is not in the project.
- A page that changes while it is recorded; two recordings of different pages.
- A program that opens thousands of files; a program that refuses to be watched.

## Requirements

- **FR-001**: The tool MUST read HAR captures and list each request: method, address, result, kind, and the names of the fields sent.
- **FR-002**: The tool MUST tie a request to the function that sent it when the capture holds the call stack, using the project's names when the script is the project's own file.
- **FR-003**: The tool MUST NOT print cookie values, header values, passwords in addresses, long key-like values, or request and response bodies.
- **FR-004**: The tool MUST refuse a file that is not a HAR capture with a plain reason, and MUST say that Wireshark files are not read yet.
- **FR-005**: The tool MUST limit how much of a capture it reads and say so when a limit is reached.
- **FR-006**: The tool MUST record a page's elements (place, size, text) and its accessibility tree (role, name) to a file.
- **FR-007**: The tool MUST compare two page recordings and list what was added, removed, moved or renamed.
- **FR-008**: The tool MUST list the files a watched native program opens and the connections it makes, with a count and the function each came from.
- **FR-009**: File and network recording MUST keep names only and MUST follow the existing lock on live watching for AI agents.
- **FR-010**: The README, the manual and the agent guide MUST describe each part when it lands, and the README's "not built yet" list MUST lose that entry.

## Success Criteria

- **SC-001**: On a capture with known answers, every request and every sender is named correctly.
- **SC-002**: No secret value planted in a test capture appears in any answer.
- **SC-003**: Comparing two recordings of a page with one planted change lists that change and no other.
- **SC-004**: On a test program with one known file and one known connection, both are listed with the right function.
- **SC-005**: Damaged input of each kind is refused without a crash.

## Assumptions

- The person's answers: HAR first and Wireshark files after; file and network recording keeps names only.
- Page recording uses the browser the tool already drives. File and network recording uses Frida, which is already an optional extra. No new dependency.
