# Benchmarks

`compare.py` counts how many direct data references each tool lists. The referee is binutils `objdump`, which none of the tools use.

**What counts as true:** every instruction inside a function from the program's unwind table that names a data address directly (RIP-relative). This is narrow on purpose. It does not measure decompiled code quality, types, or references through registers.

**Bias to know about:** RE-COMPadre's index is built from exactly this kind of reference, so 100% is what it should score. The useful numbers are the other columns.

## Results, 23 December 2026

2 CPU cores, Linux. RE-COMPadre 0.1.0, zword 0.2.4, Ghidra 12.2 with default analysis on OpenJDK 25.

| Program | References | Zero-filled | RE-COMPadre | Ghidra | zword alone | zword alone, zero-filled |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| known.exe (tests/fixtures) | 131 | 49 | 131 | 131 | 82 | 0 |
| capstone.dll 5.0.9 | 4,334 | 212 | 4,334 | 4,330 | 4,035 | 0 |
| OpenBLAS from numpy 2.3.4 | 1,884 | 197 | 1,884 | 1,880 | 1,687 | 0 |

zword does not list references to memory that has no bytes in the file. That is why the raw index exists.

Time: RE-COMPadre is the whole of `init`, self-test included. Ghidra is the "Total Time" it reports for its own analysis, which also covers types, parameters and more.

| Program | RE-COMPadre | Ghidra |
| --- | ---: | ---: |
| capstone.dll | 5.6 s | 90 s |
| OpenBLAS | 19.3 s | 375 s |

SHA-256: capstone.dll `76958e18380023a68fd1714fa2e01c594cc6db1955a07ad6937b66e66dc5d6c3` (from the capstone 5.0.9 Windows wheel), OpenBLAS `860d95b1c38e637ce4509f5fa24fbf2a98ba8696f9f3d28bf184bee74ad9a325` (from the numpy 2.3.4 Windows wheel).

## Run it

```bash
recompadre init capstone.dll
analyzeHeadless ghidra-project p -import capstone.dll -scriptPath benchmarks -postScript Dump.java "$PWD/ghidra.txt"
python benchmarks/compare.py capstone.dll ghidra.txt --zword
```
