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

### Where the programs come from

capstone.dll `76958e18380023a68fd1714fa2e01c594cc6db1955a07ad6937b66e66dc5d6c3` (capstone 5.0.9 wheel, BSD). OpenBLAS `860d95b1c38e637ce4509f5fa24fbf2a98ba8696f9f3d28bf184bee74ad9a325` (numpy 2.3.4 wheel, BSD). rg.exe from the ripgrep 14.1.0 wheel (MIT or Unlicense). SDL2.dll from pysdl2-dll 2.32.10 (zlib). esbuild.exe from @esbuild/win32-x64 0.28.2 (MIT). The apps come from Androguard's test data: Jamendo (Apache-2.0) and A2DP Volume (GPL-3.0). REA is MIT and Ghidra is Apache-2.0. None of these files are included in this repository.

## Run it

```bash
recompadre init capstone.dll
analyzeHeadless ghidra-project p -import capstone.dll -scriptPath benchmarks -postScript Dump.java "$PWD/ghidra.txt"
python benchmarks/compare.py capstone.dll ghidra.txt --zword
python benchmarks/agent_session.py capstone.dll CODE_RVA DATA_RVA
python benchmarks/app_referees.py app.apk library.jar
```
