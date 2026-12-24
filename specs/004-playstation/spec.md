# Feature Specification: PlayStation 1 games, double-checked

**Feature Directory**: `specs/004-playstation`

**Created**: 2026-12-24

**Status**: Ready for planning

**Input**: "I want to add PlayStation 1 game support." Answers from the owner: open the game's main program with the same commands as Wii; both readers must agree for TRUE; a full decompile with `save DIR`; data reached through the gp register is TRUE only when the second engine shows the same offset and gp is set once; the owner extracts files from the disc; work on the branch `try/ps1`.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Open a game's main program (Priority: P1)

A person has the files of a PlayStation 1 game that they copied from their own disc. They open the main program, the file that `SYSTEM.CNF` names (for example `SLUS_012.34`). Every function can be found, read and followed, with addresses written the way the console community writes them.

**Why this priority**: Today the engine reads one function of such a file at a time, but the program does not open as a project.

**Independent Test**: Build a small program with known functions for the console's processor, pack it as a main program whose data comes before its code, open it, and find every function and call that was written.

**Acceptance Scenarios**:

1. **Given** a main program, **When** it is opened, **Then** the self-test runs and functions can be listed, decompiled and shown as raw instructions.
2. **Given** a main program whose data lies before and after its code, **Then** data is not read as code, and `status` says where the code was found.
3. **Given** memory that the game uses but that has no bytes in the file, **Then** references to it are still listed.
4. **Given** a damaged or cut-off file, **Then** the answer is one plain line, never a crash.
5. **Given** a disc image, **Then** the person is told that disc images are not read and which file to copy out instead.

---

### User Story 2 - Two readers check calls and data (Priority: P1)

A second reader written by us reads the same bytes as the engine. Calls, callers, function starts, and reads and writes of data are compared. A claim is TRUE only when both agree.

**Independent Test**: In the known program, claim true and false calls, callers, reads and writes. True ones come back TRUE, false ones FALSE with the right answer, and one that only a single reader can see comes back CANNOT CHECK.

**Acceptance Scenarios**:

1. **Given** a function, **When** it is decompiled, **Then** the answer says whether both readers agree on its calls.
2. **Given** an address in memory, **Then** `xrefs` lists the code that reads, writes or takes it.
3. **Given** an address that is built from two instructions, **Then** it is reported only when it is the same on every path to the place that uses it, and the instruction that runs together with a jump is counted in the right order.
4. **Given** data reached through the gp register, **Then** a claim is TRUE only when the second engine shows the same offset from gp in that function and gp is set exactly once in the whole program. Otherwise it is CANNOT CHECK.
5. **Given** a jump through a table, **Then** its cases stay inside the function they belong to.
6. **Given** the self-test, **Then** it compares function starts, calls and data references of random functions and ends with PASSED or says what differs.

---

### User Story 3 - Try a function and test a rewrite (Priority: P2)

A person asks what a function returns for given inputs, or whether their rewrite behaves like the original. The function runs in an emulator; the game never starts.

**Acceptance Scenarios**:

1. **Given** the optional emulator is installed, **Then** `run`, the `emulate` claim and `same` work on a main program.
2. **Given** it is not installed, **Then** these commands say in one line how to install it. Everything else works without it.
3. **Given** a function uses the console's 3D maths unit or calls the console's built-in system code, **Then** the answer is DID NOT FINISH and no result is claimed.

---

### User Story 4 - The whole program as a folder (Priority: P1)

A person asks for every function at once. `save DIR` writes one C file per function, the list of calls and the text strings, and says for each function whether both readers agree.

**Acceptance Scenarios**:

1. **Given** an opened main program, **Then** `save DIR` writes every function our reader found, and instructions the engine has no C for stand in their place as real instructions.

### Edge Cases

- A function that never returns.
- Zero bytes used as padding between functions.
- A register that holds two different addresses, depending on the path.
- An address the engine writes as a negative number.
- A file that claims to load outside the console's memory, or to be larger than it.
- A file built so that looking for its code would take without end.
- A trap instruction of a later processor, which real games carry after a division.
- A project from somebody else that brings a made-up view or index.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The tool MUST open a PlayStation 1 main program.
- **FR-002**: The tool MUST NOT read disc images and MUST say which file to copy out instead. It decrypts nothing.
- **FR-003**: Addresses MUST be shown and accepted as the full console addresses.
- **FR-004**: The memory the console has after the end of the file MUST count as part of the program, so references to it are kept.
- **FR-005**: Our own reader MUST find where the code lies inside the file, function starts, direct calls and jumps between functions without using the engine.
- **FR-006**: Our own reader MUST find reads, writes and taken addresses of data, including addresses built from two instructions and addresses relative to gp.
- **FR-007**: A two-instruction address MUST be reported only when it has the same value on every path.
- **FR-008**: The cases of a jump table MUST stay in the function that jumps to them.
- **FR-009**: `init`, `status`, `dec`, `asm`, `at`, `functions`, `strings`, `xrefs`, `callers`, `callees`, `claim`, `selftest` and `save` MUST work on a main program.
- **FR-010**: A claim about a call, a caller, a read or a write MUST be TRUE only when both readers agree, FALSE when our reader disproves it, and CANNOT CHECK otherwise.
- **FR-011**: A claim about data reached through gp MUST follow the owner's rule: same offset in the second engine's C, and gp set exactly once.
- **FR-012**: The self-test MUST compare both readers on function starts, calls and data references.
- **FR-013**: Instructions of the 3D maths unit MUST be shown as instructions, never as blanks.
- **FR-014**: `run`, the `emulate` claim and `same` MUST work when the optional emulator is installed, and MUST explain how to install it when it is not.
- **FR-015**: An emulation that cannot be completed MUST claim no result.
- **FR-016**: No new package may be added. The emulator stays the optional extra that exists.
- **FR-017**: Everything worked out about a game MUST be kept in the user's own folder, never read from the project.
- **FR-018**: Names and text from a game file MUST be treated as data and shown so that they cannot steer a terminal.
- **FR-019**: Damaged files MUST lead to one plain line, and no file may make the tool use unbounded memory.
- **FR-020**: README, manual, agent guide and skill MUST describe what works on a PlayStation 1 program and what does not.
- **FR-021**: Tests MUST use programs written for this project. No game file and no number from a commercial game may enter the repository.

### Key Entities

- **Main program**: the one file the console starts, named in `SYSTEM.CNF`. One block of bytes that holds data and code together.
- **View**: the same bytes in a form the second engine reads, plus the console's memory after the file.
- **gp**: a register the game sets once at its start and uses to reach small data.

## Success Criteria *(mandatory)*

- **SC-001**: In the known program, every written function, call, read and write is found, and nothing is reported that was not written.
- **SC-002**: Against the linker's own records of the known program, every call and every data reference our reader reports leads to the recorded address.
- **SC-003**: On the known program the self-test ends with PASSED.
- **SC-004**: Emulated results match the answers written in the source for every known function that the emulator can run.
- **SC-005**: No test file makes the tool crash or wait without end.
- **SC-006**: Every existing test still passes.

## Assumptions

- The person copies the game's files from their own disc. PlayStation 1 discs are not encrypted, but reading disc images is left out of this feature.
- Code that a game loads later from other files is out of scope. References into it are listed as addresses with no code behind them.
- The console's built-in system calls are shown by table and number, without names.
- Watching a game while it runs is out of scope.
- The known program is built by a modern compiler. What compilers of the console's time did differently (gp data, jump tables, the 3D maths unit, system calls) is assembled by hand in the tests.
