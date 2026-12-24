# Feature Specification: Wii and GameCube games, double-checked

**Feature Directory**: `specs/003-wii-gamecube`

**Created**: 2026-12-23

**Status**: Ready for planning

**Input**: "We need to have a feature that enables double check on Wii." Answers from the owner: open the main game file and its code modules; double-check calls and data; add emulation now with Unicorn as an optional extra; prove it with an outside referee.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Open a game's code (Priority: P1)

A person has the files of a Wii or GameCube game that they extracted from their own disc. They open the main game file, or the folder that holds it and its code modules. Every function can be found, read and followed, with addresses written the way the console community writes them.

**Why this priority**: Today such a file does not open at all.

**Independent Test**: Build a small program with known functions for the console's processor, pack it as a main game file plus one module, open the folder, and find every function and call that was written.

**Acceptance Scenarios**:

1. **Given** a main game file, **When** it is opened, **Then** the self-test runs and functions can be listed, decompiled and shown as raw instructions.
2. **Given** a folder with a main game file and modules, **Then** they are opened as one program, and a call from a module into the main file (and back) leads to the right function.
3. **Given** a module on its own, **Then** it opens, and references that lead outside it are named as unresolved, never guessed.
4. **Given** a damaged or cut-off file, **Then** the answer is one plain line, never a crash.
5. **Given** a disc image, **Then** the person is told that disc images are encrypted, that the tool does not decrypt, and which files to extract instead.

---

### User Story 2 - Two readers check calls and data (Priority: P1)

For console code, a second reader written by us reads the same bytes as the engine. Calls, callers, function starts, and reads and writes of data are compared. A claim is TRUE only when both agree.

**Independent Test**: In the known program, claim true and false calls, callers, reads and writes. True ones come back TRUE, false ones FALSE with the right answer, and one that only a single reader can see comes back CANNOT CHECK.

**Acceptance Scenarios**:

1. **Given** a function, **When** it is decompiled, **Then** the answer says whether both readers agree on its calls.
2. **Given** an address in memory, **Then** `xrefs` lists the code that reads, writes or takes it, including memory that has no bytes in the file, and says what the second engine says.
3. **Given** an address that is built from two instructions, **Then** it is reported only when it is the same on every path to the place that uses it.
4. **Given** data that is reached through the console's two base registers, **Then** it is resolved when their values are found in the start code, and counted as a limit when they are not.
5. **Given** the self-test, **Then** it compares function starts, calls and data references of random functions and ends with PASSED or says what differs.

---

### User Story 3 - Try a function and test a rewrite (Priority: P2)

A person asks what a function returns for given inputs, or whether their rewrite behaves like the original. The function runs in an emulator; the game never starts.

**Independent Test**: Emulate a known function and compare the result with the answer written in the source. Compare a correct and a wrong rewrite with the original.

**Acceptance Scenarios**:

1. **Given** the optional emulator is installed, **Then** `run`, the `emulate` claim and `same` work on console code.
2. **Given** it is not installed, **Then** these commands say in one line how to install it. Everything else works without it.
3. **Given** a function uses an instruction the emulator cannot model, such as the console's paired-number math, **Then** the answer is DID NOT FINISH and no result is claimed.
4. **Given** a rewrite built for a PC and an original built for the console, **Then** `same` compares their results.

---

### User Story 4 - Proof (Priority: P2)

The results are measured against a referee that is neither of our two readers, on open-source code built for the console's processor, and the numbers are published.

**Acceptance Scenarios**:

1. **Given** open-source programs built with the linker's own reference records kept, **Then** our list of calls and data references is compared with those records and the score is recorded in `benchmarks/`.

### Edge Cases

- Code that jumps through a table: the targets are named as not followed.
- A function that never returns.
- Zero bytes used as padding between functions.
- Two modules that want the same place in memory.
- A module that names a module which is not in the folder.
- Addresses above 0x80000000 written with or without `0x`.
- A project from somebody else that brings a made-up linked view or index.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The tool MUST open a main game file (`.dol`), a code module (`.rel`), a folder that holds them, and a PowerPC program in ELF form.
- **FR-002**: Files in a folder MUST be opened as one program: each module gets its own place in memory, and its recorded references are applied.
- **FR-003**: A reference to a module that is absent MUST be listed as unresolved.
- **FR-004**: The tool MUST NOT read encrypted disc images and MUST say what to extract instead.
- **FR-005**: Addresses MUST be shown and accepted as the full console addresses.
- **FR-006**: Our own reader MUST find function starts, direct calls and jumps between functions without using the engine.
- **FR-007**: Our own reader MUST find reads, writes and taken addresses of data, including addresses built from two instructions and addresses relative to the two base registers.
- **FR-008**: A two-instruction address MUST be reported only when it has the same value on every path.
- **FR-009**: `dec`, `asm`, `at`, `functions`, `strings`, `xrefs`, `callers`, `callees`, `path`, `bytes`, `find`, `notes`, `name`, `draft`, `claim`, `check`, `diff`, `port` and `selftest` MUST work on console code.
- **FR-010**: A claim about a call, a caller, a read or a write MUST be TRUE only when both readers agree, FALSE when our reader disproves it, and CANNOT CHECK otherwise.
- **FR-011**: The self-test MUST compare both readers on function starts, calls and data references.
- **FR-012**: The console's paired-number instructions MUST be shown as instructions, never as blanks.
- **FR-013**: `run`, the `emulate` claim and `same` MUST work on console code when the optional emulator is installed, and MUST explain how to install it when it is not.
- **FR-014**: An emulation that cannot be completed MUST claim no result.
- **FR-015**: The emulator MUST stay an optional extra, and its license MUST be named in `NOTICE`.
- **FR-016**: Everything worked out about a game MUST be kept in the user's own folder, never read from the project.
- **FR-017**: Names and text from a game file MUST be treated as data and shown so that they cannot steer a terminal.
- **FR-018**: Damaged files MUST lead to one plain line, and no file may make the tool use unbounded memory.
- **FR-019**: A benchmark MUST compare our references with a referee that is not one of the two readers, and its numbers MUST be published as measured.
- **FR-020**: README, manual, agent guide and skill MUST describe what works on console code and what does not.

### Key Entities

- **Linked view**: the main file and its modules laid out in memory as the console would, with module references applied.
- **Module**: a code file that is placed in memory when the game loads it; its references are recorded in the file.
- **Base registers**: two registers that the game sets once at start and uses to reach small data.

## Success Criteria *(mandatory)*

- **SC-001**: In the known program, every written function, call, read and write is found, and nothing is reported that was not written.
- **SC-002**: Against the referee, at least 99% of calls and at least 95% of data references are found, and no reference is reported to a wrong address.
- **SC-003**: On the known program the self-test ends with PASSED.
- **SC-004**: A 5 MB game file is ready in under one minute on a 2-core machine.
- **SC-005**: Emulated results match the answers written in the source for every known function that the emulator can run.
- **SC-006**: No test file makes the tool crash or wait without end.

## Assumptions

- The person extracts game files from their own disc with other software. The tool never decrypts.
- GameCube and Wii share the processor family and the file formats, so both are covered.
- Wii U programs are out of scope.
- Symbol maps that some discs carry are not read in this feature.
- Watching a console game while it runs is out of scope.
