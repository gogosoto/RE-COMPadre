# Benchmarks

`compare.py` counts how many direct data references each tool lists. The referee is binutils `objdump`, which none of the tools use.

**What counts as true:** every instruction inside a function from the program's unwind table that names a data address directly (RIP-relative). This is narrow on purpose. It does not measure decompiled code quality, types, or references through registers.

**Bias to know about:** RE-COMPadre's index is built from exactly this kind of reference, so 100% is what it should score. The useful numbers are the other columns.

## Results, 23 December 2026

2 CPU cores, Linux. RE-COMPadre 0.2.0, zword 0.2.4, Ghidra 12.2 with default analysis on OpenJDK 25, REA 7.2.0.

### Direct data references

| Program | References | Zero-filled | RE-COMPadre | Ghidra | zword alone | zword alone, zero-filled |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| known.exe (tests/fixtures) | 131 | 49 | 131 | 131 | 82 | 0 |
| bash, Linux | 18,343 | 11,826 | 18,343 | 18,128 | 5,682 | 0 |
| capstone.dll 5.0.9 | 4,334 | 212 | 4,334 | 4,330 | 4,035 | 0 |
| OpenBLAS from numpy 2.3.4 | 1,884 | 197 | 1,884 | 1,880 | 1,687 | 0 |

zword does not list references to memory that has no bytes in the file. That is why the raw index exists.

### References through registers

There is no referee for these, so we compared with Ghidra. More than 8,300 fixed addresses agreed. The 185 differences were all the same kind: one tool names the start of a table, the other the entry. Ghidra also finds uses that ours does not, such as values passed as parameters or kept in memory.

### Setup time

RE-COMPadre is the whole of `init`, self-test included. Ghidra is the "Total Time" it reports for its own analysis, which also covers types, parameters and more.

| Program | RE-COMPadre | Ghidra |
| --- | ---: | ---: |
| bash | 3.9 s | 72 s |
| capstone.dll | 6.1 s | 90 s |
| OpenBLAS | 27.3 s | 375 s |

### Asking as an AI agent would

`agent_session.py` sends the same questions to REA (with Ghidra) and to RE-COMPadre over MCP. One run each. "First" is setup plus the first decompiled function. "Later" is the median over 20 other functions, after a 20 second pause for both tools. RE-COMPadre uses that pause to decompile ahead. Before it has finished, an answer about a new function takes 0.02 to 0.3 s.

| Program | First, RE-COMPadre | First, REA | Later, RE-COMPadre | Later, REA |
| --- | ---: | ---: | ---: | ---: |
| bash | 3.98 + 0.12 s | 82.0 s | 0.04 s | 0.02 s |
| SDL2.dll 2.32.10 | 4.31 + 0.36 s | 88.8 s | 0.03 s | 0.02 s |
| rg.exe 14.1.0 | 11.89 + 0.48 s | 150.5 s | 0.02 s | 0.01 s |
| esbuild.exe 0.28.2 | 17.24 + 0.21 s | 354.6 s | 0.03 s | 0.02 s |

For esbuild.exe, REA stopped at its default limit of 330 s on a quiet machine. The 354.6 s is from a second run with the limit raised, while our tests were also running for part of the time, so the true figure is somewhere between the two.

The capstone.dll row in the main README comes from an earlier run (96.6 s for REA). Two later runs, on a copy with one extra byte so nothing was cached, took 84.7 s each. That is also how we know REA repeats the analysis by default. `REA_GHIDRA_CHECKPOINT_DIR` turns saving on, and `REA_GHIDRA_STARTUP_TIMEOUT_MS` raises the time limit.

| Reply size in characters | RE-COMPadre | REA |
| --- | ---: | ---: |
| tool list | 10,600 | 499,329 |
| rg.exe: decompile | 7,066 | 8,713 |
| rg.exe: who uses this data | 516 | 3,218 |
| rg.exe: who calls this | 959 | 5,615 |

### Android and Java

`app_referees.py` compares our reader with Androguard 4.1.3 and with `javap -c`.

| Program | Referee | Referee found | We found | Differences |
| --- | --- | ---: | ---: | ---: |
| Jamendo player | Androguard | 7,174 | 7,174 | 0 |
| A2DP Volume | Androguard | 45,066 | 45,066 | 0 |
| hello-world.apk from Androguard's tests | Androguard | 87,252 | 87,252 | 0 |
| app-prod-debug.apk from Androguard's tests | Androguard | 114,820 | 114,820 | 0 |
| Commons Lang 3.14.0 | javap (totals per kind) | 17,991 | 17,991 | 0 |
| Guava 32.1.3 | javap (totals per kind) | 58,330 | 58,330 | 0 |

`recompadre selftest --sample 1500` also compares our reader with zword's on each program. All of them agreed on every call, field use and string.

### JavaScript

24 December 2026, RE-COMPadre 0.4.0, same machine.

**Are the calls right?** We squashed open-source code with real bundlers, hid the source maps from the tool, and let TypeScript 5's own compiler read the originals and say where each call leads. "Known" is how many calls TypeScript could settle. "Resolved" is how many of those we claim to know. We left the rest open, except for 245 calls in the webpack rows that we resolved but could not score, because the source map did not lead back from the function we named.

| Code | Bundler | Files found | Known | Resolved | Right |
| --- | --- | ---: | ---: | ---: | ---: |
| three.js | webpack 5, one module per file | 384 of 384 | 4,100 | 3,259 | 3,259 |
| three.js | webpack 5, joined | no borders kept | 4,095 | 3,261 | 3,261 |
| three.js | esbuild | no borders kept | 4,390 | 3,637 | 3,637 |
| RxJS | esbuild | no borders kept | 1,053 | 717 | 717 |
| Express 4 and its packages | webpack 5 | 150 of 150 | 390 | 185 | 185 |
| Express 4 and its packages | esbuild | 144 of 144 | 672 | 534 | 534 |

The script itself reports 9 of these as wrong. We read all 9 by hand: the bundler had pasted a small function into its caller, so the call in the squashed file really does go where we say. The entry file we wrote for each test is not counted. Browserify's map of Express is too coarse to score calls (18 known), so it is left out; its 163 modules were all listed.

**Does the readable form keep its meaning?** We took 2,800 random functions from three.js, Express and the Monaco editor, squashed our readable version again with terser, and did the same to the original. 2,744 came out identical. In the other 56 terser had chosen another spelling of the same logic, or put `!` before a function whose result nobody uses. We compared those by structure and by eye. None was invalid.

**Time.** RE-COMPadre is all of `init`, self-test included. REA is `analyze-javascript-application`, in its full mode and in its lighter `structure-only` mode.

| App | Size of the code | RE-COMPadre | REA | REA, structure only |
| --- | ---: | ---: | ---: | ---: |
| Electron API Demos, packed | 0.4 MB | 0.2 s | 6.5 s | 3.6 s |
| OpenMTP | 1.1 MB | 0.6 s | 28.5 s | 9.5 s |
| Lepton | 3.4 MB | 1.5 s | 119.0 s | 51.1 s |
| mermaid.min.js | 2.7 MB | 5.3 s | gave up after 27.5 s, 0 findings | gave up after 26.9 s, 0 findings |
| VS Code's workbench.js | 16.2 MB | 23.4 s | skipped, 0 files parsed | skipped, 0 files parsed |

REA was run with its default limits. It names the limit it hits, and some can be raised. In full mode it also follows values through the code in more ways than we do. VS Code needed 1.8 GB of memory at most in our tool.

In Electron API Demos the page sends 12 messages to the system side. We joined all 12 to their handlers. REA called all 12 ambiguous and joined none.

**WebAssembly.** Our reader and zword agreed on every one of 211,319 instructions in 450 random functions of openjpeg.wasm, webp_codec.wasm and evmole_bg.wasm: place, size, and the target of each call.

### Where the programs come from

capstone.dll `76958e18380023a68fd1714fa2e01c594cc6db1955a07ad6937b66e66dc5d6c3` (capstone 5.0.9 wheel, BSD). OpenBLAS `860d95b1c38e637ce4509f5fa24fbf2a98ba8696f9f3d28bf184bee74ad9a325` (numpy 2.3.4 wheel, BSD). rg.exe from the ripgrep 14.1.0 wheel (MIT or Unlicense). SDL2.dll from pysdl2-dll 2.32.10 (zlib). esbuild.exe from @esbuild/win32-x64 0.28.2 (MIT). The apps come from Androguard's test data: Jamendo (Apache-2.0) and A2DP Volume (GPL-3.0). Electron API Demos, Lepton, OpenMTP, Mermaid 13 and code-server 4.117 (which ships VS Code's workbench.js) are MIT, as are three.js, RxJS, Express and Monaco. REA is MIT and Ghidra is Apache-2.0. None of these files are included in this repository.

## Run it

```bash
recompadre init capstone.dll
analyzeHeadless ghidra-project p -import capstone.dll -scriptPath benchmarks -postScript Dump.java "$PWD/ghidra.txt"
python benchmarks/compare.py capstone.dll ghidra.txt --zword
python benchmarks/agent_session.py capstone.dll CODE_RVA DATA_RVA
python benchmarks/app_referees.py app.apk library.jar
node benchmarks/javascript/referee.js entry.js truth.json     # needs: npm i typescript@5
python benchmarks/javascript/score.py bundle.js truth.json     # with bundle.js.map beside it
```
