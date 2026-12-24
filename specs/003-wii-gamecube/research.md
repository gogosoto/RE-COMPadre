# Research: Wii and GameCube games

| Question | Finding | Decision |
| --- | --- | --- |
| Does a main game file open today? | No. zword 0.2.4 calls a `.dol` an unknown format | We read `.dol` and `.rel` ourselves and hand zword an ELF view of the same bytes |
| What can zword do with PowerPC code in ELF form? | Finds functions, decompiles, lists callers and callees, finds strings and their users. Its C names a data address that was built from two instructions (`*(uint32_t*)0x48310`) | zword stays the first reader. Its C is the second opinion on data addresses |
| What can it not do? | `xrefs` to data came back empty. No emulation: "The emulator runs x86-64 and AArch64" | Our reader supplies data references. Emulation needs another engine |
| Can we decode the code without a new package? | Yes. Capstone 5 (already required) decodes PowerPC and, with `CS_MODE_PS`, the paired-number instructions | Second reader on Capstone |
| Emulation | Unicorn 2.1 runs 32-bit big-endian PowerPC, with floating point once switched on. Paired-number instructions raise an exception. License GPL-2.0 | Optional extra `recompadre[emulate]`, approved by the owner. Paired-number code ends as DID NOT FINISH |
| A referee that is neither reader | A linker asked to keep its relocation records lists every instruction that names a symbol. `readelf -r` reads them. `llvm-objdump` decodes PowerPC | Referee: linker records of open-source code built for PowerPC |
| Fixtures | `zig cc -target powerpc-freestanding-eabi` builds programs and relocatable objects. `-msdata` is not supported by clang | Build `.dol` and `.rel` in the tests from zig output. Base-register code is assembled by hand |
| Disc images | Encrypted on Wii | Not read. The person extracts `main.dol` and the `.rel` files with Dolphin |
| What others do | decomp-toolkit splits `.dol` and `.rel` and follows the same relocation types. DolRecomp recompiles them | Same file facts; no code taken |
