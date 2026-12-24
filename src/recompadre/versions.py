"""Matches functions between two versions of a program, or between a program and your rewrite of it."""
import hashlib
import itertools
import random
import re

from .index import CODE_KINDS, IMM, LEA, PTR
from .util import Fail

NUMBER = re.compile(r"0x[0-9a-f]+|\b\d{2,}\b")
EDGE = [0, 1, 2, 3, 7, 8, 0xF, 0x10, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]


def prints(s, f):
    """(exact, loose) fingerprints of a function that ignore where things are placed.
    exact keeps constants; loose keeps only the shape of the code"""
    a, b = hashlib.sha1(), hashlib.sha1()
    n = 0
    for lo, hi in s.ix.parts(f):
        for x, sz, mn, ops in s.md.disasm_lite(s.img.read(lo, hi - lo), lo):
            n += 1
            if "rip" in ops:
                at = ops.index("[")
                t = next((y[1] for y in s.ix.out(x, x + 1) if not y[4]), None)
                tag = s.imports.get(t, ("", ""))[1] or (s.img.text_at(t, 200) if t is not None else "") or ""
                o = ops[:at] + "[@" + tag + "]"
                e = o
            elif ops[:2] == "0x" and (mn == "call" or mn[0] == "j"):
                t = int(ops, 16)
                o = f"+{t - f:x}" if lo <= t < hi else s.imports[s.thunks[t]][1] if t in s.thunks else "@"
                e = o if o[0] != "+" else "@"
            else:
                o, e = ops, NUMBER.sub("#", ops)
            a.update(f"{mn} {o};".encode())
            b.update(f"{mn} {e};".encode())
    return a.hexdigest(), b.hexdigest(), n


def starts(s):
    return [b for b, p in zip(s.ix.fstart, s.ix.fparent) if b == p]


def match(old, new, progress=None):
    """({old start: (new start, how sure)}, unmatched old, unmatched new)"""
    A, B = {f: prints(old, f) for f in starts(old)}, {f: prints(new, f) for f in starts(new)}
    m, used = {}, set()

    def pair(x, y, how):
        if x not in m and y not in used:
            m[x] = (y, how)
            used.add(y)
            return True
        return False
    en = {n: r for r, n in new.exports.items() if r in B}
    for r, n in old.exports.items():
        if r in A and n in en:
            pair(r, en[n], "same export name" + ("" if A[r][0] == B[en[n]][0] else ", CHANGED"))

    def unique(i, how, least):
        ga, gb = {}, {}
        for f, p in A.items():
            if f not in m and p[2] >= least:
                ga.setdefault(p[i], []).append(f)
        for f, p in B.items():
            if f not in used and p[2] >= least:
                gb.setdefault(p[i], []).append(f)
        for h, v in ga.items():
            w = gb.get(h, [])
            if len(v) == len(w) == 1:
                pair(v[0], w[0], how)
    unique(0, "identical code", 4)
    unique(1, "same code, different constants, CHANGED", 8)

    def calls(s, f):
        return [t for _, (t, k) in sorted(s.calls_from(f).items()) if k == 0]
    grew = True
    while grew:                                  # matched callers call matched functions in the same order
        grew = False
        for x, (y, _) in list(m.items()):
            p, q = calls(old, x), calls(new, y)
            if len(p) == len(q):
                for t, u in zip(p, q):
                    if t in A and u in B and t not in m and u not in used:
                        same = A[t][0] == B[u][0]
                        size = min(A[t][2], B[u][2]) / max(A[t][2], B[u][2], 1)
                        if same or size > .6:
                            grew |= pair(t, u, "called from the same place" + (", identical code" if same else ", CHANGED"))
    return m, [f for f in A if f not in m], [f for f in B if f not in used]


# ------------------------------------------------------------------------------------ behaviour
def inputs(kinds, runs, seed):
    rnd = random.Random(seed)
    for i in range(runs):
        row = []
        for j, k in enumerate(kinds):
            bits = {"i8": 8, "i16": 16, "i32": 32, "i64": 64}.get(k)
            if bits:
                v = EDGE[(i // (len(EDGE) ** j if j < 2 else 1) + j * 5) % len(EDGE)] if i < runs // 2 else rnd.getrandbits(rnd.choice([3, 8, 16, bits]))
                row.append(f"{v & ((1 << bits) - 1):#x}")
            elif re.fullmatch(r"buf\d+", k):
                n = int(k[3:])
                mode = i % 4
                b = bytes(n) if mode == 0 else bytes([255]) * n if mode == 1 else bytes(rnd.randrange(32, 127) for _ in range(n - 1)) + b"\0" if mode == 2 else rnd.randbytes(n)
                row.append("hex:" + b[:n].hex())
            else:
                row.append(k)                    # a fixed value the person gave
        yield row


def real(s, r, kinds):
    """inputs a watch saw this function get. Pointers are useless later, so only whole-number arguments count"""
    from .live import saved
    if all(re.fullmatch(r"i\d+", k) for k in kinds):
        for args, _ in saved(s)["samples"].get(f"{r:X}", []):
            if len(args) >= len(kinds):
                yield [f"{v & ((1 << int(k[1:])) - 1):#x}" for v, k in zip(args, kinds)]


def outcome(s, r, args, width):
    """what a caller can observe: the return value and every byte written outside the stack"""
    j = s.emulate(r, args)
    st = j.get("stop", {})
    if st.get("reason") != "returned" or "return" not in j:
        return None, f"stopped at {st.get('at', '?')}: {st.get('reason')} {st.get('instruction', '')}".strip()
    w = j.get("memory_written", {})
    if w.get("next_offset"):
        return None, "it wrote more memory than one answer can list"
    bufs, glob = [], []
    for x in w.get("ranges", []):
        (glob if x.get("region", "").startswith("image") else bufs).append((x["address"], x["bytes"], x.get("length")))
    ret = int(j["return"]["rax"], 16) & ((1 << width) - 1) if width else None
    return (ret, tuple(sorted(bufs)), tuple(b for _, b, _ in sorted(glob))), ""


def compare(a, fa, b, fb, kinds, width, runs, seed):
    """(number of equal runs, [(args, result a, result b)], [reasons a run could not be judged])"""
    same, diff, skip = 0, [], {}
    for row in itertools.chain(real(a, fa, kinds), inputs(kinds, runs, seed)):
        x, why = outcome(a, fa, row, width)
        y, why2 = outcome(b, fb, row, width)
        if x is not None and y is not None and a.img.arch != b.img.arch and (x[1:] != ((), ()) or y[1:] != ((), ())):
            x, why = None, "the two programs are for different processors, so the memory they write cannot be compared"
        if x is None or y is None:
            k = why or why2
            skip[k] = skip.get(k, 0) + 1
            if skip[k] >= 5 and not same and not diff:
                break
            continue
        if x == y:
            same += 1
        else:
            diff.append((row, x, y))
            if len(diff) >= 5:
                break
    return same, diff, skip


def draft(s, start):
    """claims about a function that the bytes prove, ready to paste into a note"""
    from . import claims, live
    f = s.fn(start)
    if not f or f[0] != start:
        raise Fail(f"{start:X} is not the start of a function")
    out = [f"function {start:X} = {f[0]:X}-{f[1]:X}"]
    direct, loads, taken = s.call_sites(start)
    if len(direct) <= 12:
        out.append(f"callers {start:X} = " + (" ".join(f"{x[1]:X}" for x in direct) or "none"))
    for site, (t, k) in sorted(s.calls_from(start).items()):
        out.append(f"calls {site:X} -> {s.nm(t).split('!')[-1] if s.nm(t) and s.addr_ok(s.nm(t).split('!')[-1], t) else format(t, 'X')}")
    seen = set()
    for lo, hi in s.ix.parts(start):
        for site, t, k, w, fl in s.ix.out(lo, hi):
            if t in seen or k in CODE_KINDS or t in s.imports or s.img.is_code(t):
                continue
            seen.add(t)
            tx = s.img.text_at(t, 200) if k in (LEA, IMM, PTR) else None
            if tx and tx[0] == '"' and "\\" not in tx and "`" not in tx and len(tx) < 90:
                out.append(f"text {t:X} = {tx}")
            else:
                q = sorted({x[1] for x in s.refs(t) if x[2] in (5, 6)} | {x[1] for x in s.ix.covering(t) if x[2] in (5, 6)})
                if 0 < len(q) <= 6 and any(lo <= x < hi for lo, hi in s.ix.parts(start) for x in q):
                    out.append(f"writes {t:X} = " + " ".join(f"{x:X}" for x in q))
    lo, hi = f[0], f[1]
    out += [f"seen {start:X} -> {s.nm(b) if isinstance(b, int) and s.nm(b) and s.addr_ok(s.nm(b), b) else format(b, 'X') if isinstance(b, int) else b}" for _, b, *_ in live.seen(s, lo=lo, hi=hi)]
    for args, ret in live.saved(s)["samples"].get(f"{start:X}", [])[:3]:
        if all(v < 1 << 32 for v in args):                       # the emulator has to agree before this is offered
            out.append(f"emulate {start:X}({', '.join(map(str, args))}) = {ret & 0xFFFFFFFF}")
    return [c for c in dict.fromkeys(out) if claims.check(s, c)[0] == claims.TRUE]
