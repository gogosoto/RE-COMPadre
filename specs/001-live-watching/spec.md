# Feature Specification: Watch programs while they run

**Feature Directory**: `specs/001-live-watching`

**Created**: 2026-12-23

**Status**: Ready for planning

**Input**: "Watch programs while they run, the way REA does it: start a program (or join one already running), show each time chosen functions run with what went in, what came out and who called them, show where indirect calls really go, show which code changes a chosen address, and run a person's own script."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - See a function run (Priority: P1)

A person names one or more functions. The program starts, or a running copy is joined, and each run of those functions is shown: what went in, what came out, and which code called it.

**Why this priority**: It is the core of live watching. Everything else builds on it.

**Independent Test**: Watch known functions in a small program whose calls, values and callers are known, and compare.

**Acceptance Scenarios**:

1. **Given** a project with a program, **When** a person watches a function by name or address, **Then** each run shows its inputs, its result and the place it returns to, using the same names and addresses as the file-based answers.
2. **Given** a copy of the program is already running, **When** the person gives its process number, **Then** it is joined without restarting it.
3. **Given** a function that runs thousands of times a second, **When** it is watched, **Then** the total is counted, a limited number of samples is shown, and the answer says how many were left out.
4. **Given** watching ends for any reason, **Then** the program is let go and keeps running, and the answer says so.

---

### User Story 2 - Fill in hidden calls (Priority: P2)

Some calls go through a table or a pointer, so the file alone does not say where they lead. While a function is watched, the real destinations of those calls are recorded. Later, the ordinary "who calls this" answer shows them too, marked as seen live.

**Why this priority**: It improves every later answer, and we have not found it in REA.

**Independent Test**: Watch a function that calls through a table; then ask who calls the destination and find the live call listed separately from the ones the file proves.

**Acceptance Scenarios**:

1. **Given** a watched function with an indirect call, **When** that call happens, **Then** its real destination is shown and saved.
2. **Given** saved live calls, **When** a person asks who calls the destination, **Then** they appear under their own heading with the date, never mixed with calls proved from the file.
3. **Given** the program file is replaced by another version, **Then** live calls saved for the old version are not shown for the new one.

---

### User Story 3 - Who changes this value? (Priority: P2)

A person points at an address, such as a score or a health value, and sees which code writes to it, how often, and what the new value is.

**Why this priority**: It is the question modders and debuggers ask most.

**Independent Test**: Watch a known global that a known function writes, and check that the reported place is that function.

**Acceptance Scenarios**:

1. **Given** a global in the program or a full address in memory, **When** it is watched for changes, **Then** each writing place is listed once with its count and the last value written.
2. **Given** the computer cannot watch that address, **Then** the answer says why and claims nothing.

---

### User Story 4 - Keep watching while someone uses the program (Priority: P2)

An agent starts watching, the person plays or clicks, and the agent then reads what was seen, as often as it likes, until it stops watching.

**Why this priority**: Most interesting things only happen when a person does something.

**Independent Test**: Start watching, read twice, stop, and check that nothing is repeated or lost and that the program is still running.

**Acceptance Scenarios**:

1. **Given** watching was left on, **When** the agent asks what was seen, **Then** it gets everything new since the last time.
2. **Given** the program ends by itself, **Then** the next answer says so.

---

### User Story 5 - Run my own script (Priority: P3)

A person or agent supplies a script that runs inside the program, for anything the built-in answers do not cover, including changing values.

**Acceptance Scenarios**:

1. **Given** a script file, **When** it is run, **Then** its messages are shown, with the script's name and fingerprint.
2. **Given** a script with an error, **Then** the error and its line are shown.

---

### User Story 6 - The owner decides whether agents may do this (Priority: P1)

Live watching really runs a program. An agent may use it only after a person switched it on for that project.

**Acceptance Scenarios**:

1. **Given** a new project, **When** an agent asks to watch, **Then** it is refused, and told what the person must type.
2. **Given** a project folder from someone else that claims the switch is on, **Then** it is still off here.
3. **Given** the switch is on, **Then** the agent may start or join any program, as REA allows.

---

### User Story 7 - What did that? (Priority: P1)

A person leaves the program alone for a moment, then does one thing, such as pressing a button. The tool lists the functions that ran only while they did it.

**Why this priority**: It finds the right place to start in a program with thousands of nameless functions.

**Independent Test**: In a program with a known command, do ordinary things, then that command, and check that its functions are listed and the ordinary ones are not.

**Acceptance Scenarios**:

1. **Given** a quiet moment was recorded, **When** one new action happens, **Then** only functions that did not run before are listed, with how often they ran.
2. **Given** functions that cannot be counted safely, **Then** the answer says how many were left out.

---

### User Story 8 - Real life as proof (Priority: P2)

What was seen live can be used elsewhere: as a claim in notes, as test inputs for a rewritten function, and as ready-made claims.

**Acceptance Scenarios**:

1. **Given** a live call was recorded, **When** notes claim it was seen, **Then** the claim is TRUE. When it was not recorded, the verdict is CANNOT CHECK, never FALSE.
2. **Given** recorded inputs of a function, **When** a rewrite is tested against the original, **Then** those real inputs are tried first.
3. **Given** recorded inputs and results, **When** claims are drafted for the function, **Then** the ones our own emulator agrees with are included.

---

### User Story 9 - Is it still the same program? (Priority: P2)

The code in memory is compared with the file. If something changed it, such as a patch or an unpacker, the answer warns that file-based answers may not fit.

**Acceptance Scenarios**:

1. **Given** an unchanged program, **Then** there is no warning.
2. **Given** a program that changes one of its own functions, **Then** the warning names that function.

### Edge Cases

- The program ends before anything is seen: say so. Do not report "never called".
- A named function never runs: say it did not run in this time, not that it is unused.
- The program refuses to be watched: stop and say so. Never try to hide or get around it.
- The running copy is a different version of the file: refuse to use this file's names and addresses on it.
- A function starts too short to watch safely: skip it and say so.
- The extra component is not installed: say the one command that installs it.
- The program is waiting inside a watched function when watching ends: say that it is let go as soon as that function returns.
- Our own process is killed: the program is still let go safely.
- Joining can crash a fragile program: the tool warns about this before a person relies on it.
- Text from the running program tries to look like an instruction or to disturb the terminal.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The tool MUST start the project's program, start another program, or join a running one by process number.
- **FR-002**: The tool MUST show, for each watched function, a total count and samples with inputs, result, thread and the place it returns to.
- **FR-003**: The tool MUST limit samples and saved data, and state exactly what was left out.
- **FR-004**: The tool MUST let the program go and leave it running when watching ends, including after an error. It MUST never close it.
- **FR-005**: The tool MUST record the real destinations of indirect calls inside watched functions.
- **FR-006**: "Who calls this" MUST show live calls apart from file-proved ones, with their date.
- **FR-007**: Live results MUST be tied to the exact program file by its fingerprint. A running program that is not that exact file MUST NOT be given this project's names or addresses.
- **FR-008**: The tool MUST show which places write to a chosen address, with counts and the last value.
- **FR-009**: Watching MUST be able to continue across several questions from an agent until it is stopped, and MUST end when the agent disconnects.
- **FR-010**: The tool MUST run a supplied script and show its messages, its errors and its fingerprint.
- **FR-011**: The tool MUST list running programs by name, so one can be chosen.
- **FR-012**: An agent's request to watch, list programs or run a script MUST be refused until a person switches it on for that project.
- **FR-013**: The switch MUST be kept outside the project folder, and no request from an agent through the tool can change it.
- **FR-014**: Text that comes from the running program MUST be cleaned for display and marked as data, not instructions.
- **FR-015**: The feature MUST be optional to install, and everything else MUST work without it.
- **FR-016**: Every answer MUST state what was not covered: "not seen" never means "never happens".

- **FR-017**: The tool MUST list functions that ran during an action and not during the quiet time before it.
- **FR-018**: Notes MUST be able to claim that a call was seen live. A call that was not recorded MUST be CANNOT CHECK, never FALSE.
- **FR-019**: Recorded real inputs MUST be tried first when a rewrite is tested, and claims drafted from them MUST be checked before they are offered.
- **FR-020**: The tool MUST compare running code with the file and name the functions that differ.
- **FR-021**: A function MUST be skipped, and counted as skipped, when watching it could damage the program.

### Key Entities

- **Watch**: one period of watching a program: what was asked, when, which process, and how it ended.
- **Live call**: a place in the program, the function it really reached, how often, and when it was seen, tied to the program's fingerprint.
- **Switch**: per project and per computer, whether agents may watch.

## Success Criteria *(mandatory)*

- **SC-001**: On a test program with known behaviour, every watched call, value, caller and hidden destination matches the known answer, on Windows and Linux.
- **SC-002**: On a real open-source app, a person sees the first live call within 5 seconds of asking.
- **SC-003**: After every test, including the ones that fail on purpose, the watched program is still running or ended by itself.
- **SC-004**: With the switch off, no agent request starts or joins any program.
- **SC-005**: A function called a million times is counted in full, and the answer stays short enough to read.

## Assumptions

- Native 64-bit programs for the computer the tool runs on come first. Android, Java, .NET and JavaScript live watching belong to their own features.
- Watching a program on another device comes with the Android feature.
- Recording the files and network a program touches comes later.
- The person has the right to run and examine the program.
