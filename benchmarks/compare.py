"""Compares reference lists with a referee that is neither tool: binutils objdump.

    python benchmarks/compare.py PROGRAM [ghidra-dump.txt]

Run it inside a recompadre project whose default target is PROGRAM. The Ghidra dump comes from benchmarks/Dump.java.
Truth here is narrow on purpose: every instruction inside a function listed in the program's unwind table that names a
data address directly (RIP-relative), as decoded by objdump. Any tool that lists references should list all of these.
"""
import bisect
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from recompadre.project import Project  # noqa: E402
from recompadre.session import Session  # noqa: E402

LINE = re.compile(r"^\s*([0-9a-f]+):\t([^\t]+?)\s*(?:#\s*(?:0x)?([0-9a-f]+).*)?$")


def truth(c):
    """{(site, data target)}, {those that use a vector instruction}"""
    st, en = list(c.ix.fstart), list(c.ix.fend)
    p = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", c.img.path], stdout=subprocess.PIPE, text=True, errors="replace")
    t, vec = set(), set()
    for line in p.stdout:
        m = LINE.match(line)
        if not m or not m[3]:
            continue
        a, x = int(m[1], 16) - c.base, int(m[3], 16) - c.base
        i = bisect.bisect_right(st, a) - 1
        if i < 0 or a >= en[i] or not 0 <= x < c.size or not c.img.sec(x) or c.img.is_code(x):
            continue
        t.add((a, x))
        if m[2].startswith("v"):
            vec.add((a, x))
    return t, vec


def main():
    c = Session(Project.find())
    if os.path.abspath(sys.argv[1]) != os.path.abspath(c.img.path):
        sys.exit("PROGRAM is not this project's default target")
    t, vec = truth(c)
    zero = {(a, x) for a, x in t if c.img.off(x) is None}
    rc = {(s, x) for x, s, *_ in c.ix.to(0, c.size)}
    got = {"RE-COMPadre": rc}
    if len(sys.argv) > 2:
        gh, fn = set(), set()
        for line in open(sys.argv[2]):
            f = line.split()
            if f[0] == "R":
                gh.add((int(f[1], 16), int(f[2], 16)))
            else:
                fn.add(int(f[1], 16))
        got["Ghidra"] = gh
        prim = {b for b, p in zip(c.ix.fstart, c.ix.fparent) if b == p}
        print(f"function starts in the unwind table: {len(prim):,}; Ghidra has {len(prim & fn):,}")
    z, t0 = set(), time.time()
    if "--zword" in sys.argv or len(t) < 3000:
        for x in {x for _, x in t}:
            z |= {(s, x) for s in c.z.refs(x)[0]}
        got["zword alone"] = z
    print(f"direct data references according to objdump: {len(t):,} ({len(zero):,} to zero-filled memory, {len(vec):,} by vector instructions)")
    print(f"{'':14}{'all':>18}{'zero-filled':>18}{'vector':>18}")
    for n, g in got.items():
        print(f"{n:14}" + "".join(f"{len(q & g):>9,} {len(q & g) / max(1, len(q)):>7.2%} " for q in (t, zero, vec)))
        for a, x in sorted(t - g)[:3]:
            print(f"    missing e.g. {a:X} -> {x:X}: {next(c.dis(a, 1))[2]}")


if __name__ == "__main__":
    main()
