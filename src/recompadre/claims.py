"""Claims: statements in your notes that recompadre checks against the program's bytes.

Write them anywhere in a Markdown or text note:

    claim: calls 1040 -> Sleep
    The timer callback is `claim: function 12F0 = 12D0`.

`claim[name]: ...` picks a target other than the default.
"""
import os
import re

from .index import CALL, CALLSLOT, JMP, JMPSLOT, READ, RW, WRITE
from .util import Fail, short

LINE = re.compile(r"\bclaim(?:\[([\w-]+)\])?:[ \t]+([^`\n]+)")
TRUE, FALSE, UNKNOWN, BAD = "TRUE", "FALSE", "CANNOT CHECK", "UNREADABLE"
SYNTAX = """calls SITE -> TARGET          the call or jump at SITE goes to TARGET
callers ADDR = SITE SITE ...  exactly these direct call sites (or: none)
writes ADDR = SITE ...        exactly these instructions write to ADDR (or: none)
reads ADDR = SITE ...         exactly these instructions read from ADDR (or: none)
function ADDR = START[-END]   ADDR is inside the function that starts at START
returns SITE = ADDR           the call at SITE returns to ADDR
bytes ADDR = HEX              the file holds these bytes at ADDR
import ADDR = NAME            the import slot or thunk at ADDR is NAME
text ADDR = "..."             this string is at ADDR
emulate FUNC(1, 2) = VALUE    emulated with these arguments, FUNC returns VALUE
same FUNC(i32, i32) = target:FUNC   both behave alike on 100 inputs (a rewrite against the original)
seen FUNC -> FUNC              a watch saw this call happen while the program ran"""


def _sites(s, txt):
    txt = txt.strip()
    return set() if txt.lower() == "none" else {s.addr(x) for x in re.split(r"[\s,]+", txt) if x}


def _same(want, got, basis):
    if want == got:
        return TRUE, basis
    d = []
    if want - got:
        d.append("not there: " + " ".join(f"{x:X}" for x in sorted(want - got)))
    if got - want:
        d.append("missing from the claim: " + " ".join(f"{x:X}" for x in sorted(got - want)[:12]) + (" ..." if len(got - want) > 12 else ""))
    return FALSE, "; ".join(d)


def _calls(s, rest):
    a, arrow, b = rest.partition("->")
    if not arrow:
        return BAD, "write it as: calls SITE -> TARGET"
    site, want = s.addr(a), s.addr(b)
    rows = [x for x in s.ix.out(site, site + 1) if x[2] in (CALL, JMP, CALLSLOT, JMPSLOT)]
    if rows:
        got = rows[0][1]
        return (TRUE, "proved from the instruction bytes") if want in s.same(got) else (FALSE, f"it goes to {s.label(got)}")
    real = s.boundary(site)
    if real != site:
        return FALSE, f"{site:X} is in the middle of the instruction at {real:X}"
    q = next(s.dis(site, 1))
    if q[2].split()[0] in ("call", "jmp"):
        if re.fullmatch(r"(call|jmp) [0-9A-F]+", q[2]):
            got = int(q[2].split()[1], 16)
            return (TRUE, "proved from the instruction bytes") if want in s.same(got) else (FALSE, f"it goes to {s.label(got)}")
        return UNKNOWN, f"{q[2]}: the target is decided while the program runs"
    return FALSE, f"{site:X} is not a call: {q[2]}"


def _emulate(s, rest):
    m = re.fullmatch(r"\s*(.+?)\((.*)\)\s*=\s*(-?(?:0x[0-9a-fA-F]+|\d+))\s*", rest)
    if not m:
        return BAD, "write it as: emulate FUNC(1, 2) = 3"
    r = s.addr(m[1])
    f = s.fn(r)
    if not f or f[0] != r:
        return FALSE, f"{r:X} is not the start of a function"
    try:
        j = s.emulate(r, [x.strip() for x in m[2].split(",") if x.strip()])
    except Fail as e:
        return UNKNOWN, str(e)
    stop = j.get("stop", {})
    if stop.get("reason") != "returned" or "return" not in j:
        return UNKNOWN, f"the emulator stopped at {stop.get('at', '?')}: {stop.get('reason')} {stop.get('instruction', '')}".strip()
    want, rax, low = int(m[3], 0), int(j["return"]["rax"], 16), int(j["return"]["low32"], 16)
    if want in (rax, low) or want < 0 and (want & 0xFFFFFFFF == low or want & (1 << 64) - 1 == rax):
        return TRUE, f"one engine: {j.get('engine', 'zword')}'s emulator. The program itself was not run"
    return FALSE, f"it returns {low:#x}" + (f" (rax {rax:#x})" if rax != low else "")


def _same_code(s, rest):
    from .session import Session
    from .versions import compare
    m = re.fullmatch(r"\s*(.+?)\(([^)]*)\)\s*=\s*([\w-]+):(.+)", rest)
    if not m:
        return BAD, "write it as: same FUNC(i32, buf16) = target:FUNC"
    o = Session(s.project, m[3])
    fa, fb = s.addr(m[1]), o.addr(m[4])
    n, diff, skip = compare(s, fa, o, fb, [x.strip() for x in m[2].split(",") if x.strip()], 32, 100, 1)
    if diff:
        return FALSE, f"with ({', '.join(diff[0][0])}) they return {diff[0][1][0]:#x} and {diff[0][2][0]:#x}, or write different memory"
    if skip or not n:
        return UNKNOWN, f"{n} runs agree; {sum(skip.values())} could not be judged: {next(iter(skip), 'no inputs')}"
    return TRUE, f"{n} inputs gave the same 32-bit result and the same writes. Strong evidence, not proof"


def _seen(s, rest):
    from . import live
    a, arrow, b = rest.partition("->")
    if not arrow:
        return BAD, "write it as: seen FUNC or SITE -> FUNC"
    r, f = s.addr(a), s.fn(s.addr(a))
    lo, hi = (r, f[1]) if f and f[0] == r else (r, r + 1)
    to = b.strip()
    want = {to} if "!" in to else s.same(s.addr(to)) | {s.addr(to)}
    got = [x for x in live.seen(s, lo=lo, hi=hi) if x[1] in want]
    if got:
        return TRUE, f"seen live {sum(x[2] for x in got):,} time(s), last on {max(x[3] for x in got)}"
    return UNKNOWN, "no recorded watch saw it. That does not mean it never happens"


def check(s, text):
    """(verdict, explanation)"""
    kind, _, rest = text.strip().partition(" ")
    try:
        if kind == "calls":
            return _calls(s, rest)
        if kind == "emulate":
            return _emulate(s, rest)
        if kind == "same":
            return _same_code(s, rest)
        if kind == "seen":
            return _seen(s, rest)
        a, eq, b = rest.partition("=")
        if kind not in ("callers", "writes", "reads", "function", "returns", "bytes", "import", "text"):
            return BAD, f"unknown claim '{kind}'"
        if not eq or not a.strip() or not b.strip():
            return BAD, "write it as: " + next(x for x in SYNTAX.split("\n") if x.startswith(kind)).split("  ")[0]
        r = s.addr(a)
        if kind == "callers":
            direct, loads, taken = s.call_sites(r)
            v, why = _same(_sites(s, b), {x[1] for x in direct}, "every direct call in the raw code")
            if v == TRUE and s.img.arch != "x86":                # console code: the second reader must list the same
                z, cut = s.z.callers(r)
                mine = {x[1] for x in direct}
                if z - mine or (mine - z and not cut):
                    odd = sorted((z - mine) | (mine - z))
                    return UNKNOWN, "the two readers disagree about " + ", ".join(f"{x:X}" for x in odd[:6]) + ". Settle it with asm"
                why = "both readers list the same call sites"
            return v, why + (f"; also loaded into a register at {len(loads)} place(s)" if loads else "") + \
                (f"; its address is taken at {len(taken)} place(s)" if taken else "")
        if kind in ("writes", "reads"):
            ks = (WRITE, RW) if kind == "writes" else (READ, RW)
            got = {x[1] for x in s.refs(r) if x[2] in ks} | {x[1] for x in s.ix.covering(r) if x[2] in ks}
            v, why = _same(_sites(s, b), got, f"every {kind[:-1]} that can be traced in the raw code; pointers passed in or kept in memory are not covered")
            if v == TRUE and s.img.arch != "x86":                # console addresses are built in two steps: the second reader must see them too
                seen = s.confirms(r, got)
                if seen != got:
                    return UNKNOWN, f"only our reader sees the {kind[:-1]} at " + ", ".join(f"{x:X}" for x in sorted(got - seen)[:6]) + "; the second engine does not name this address there"
                if not got and s.z.refs(r, 16)[0]:
                    return UNKNOWN, "our reader finds none, but the second engine lists references to this address. Look at: xrefs"
                why = ("both readers see this address used at these places" if got else "neither reader finds one") + "; pointers passed in or kept in memory are not covered"
            return v, why
        if kind == "function":
            f = s.fn(r)
            if not f:
                return FALSE, f"no known function contains {r:X}"
            lo, _, hi = b.partition("-")
            lo, hi = s.addr(lo), s.addr(hi) if hi.strip() else None
            if lo != f[0] or (hi is not None and hi != f[1]):
                return FALSE, f"it is {f[0]:X}-{f[1]:X} ({f[2]})"
            return TRUE, f[2]
        if kind == "returns":
            q = next(s.dis(r, 1))
            if not q[2].startswith("call") or s.boundary(r) != r:
                return FALSE, f"{r:X} is not a call: {q[2]}"
            got = r + len(q[1])
            return (TRUE, "proved from the instruction length") if s.addr(b) == got else (FALSE, f"it returns to {got:X}")
        if kind == "bytes":
            h = re.sub(r"[\s,]", "", b).lower()
            if not re.fullmatch(r"(?:[0-9a-f]{2})+", h):
                return BAD, "the right side is not hex bytes"
            got = s.img.read(r, len(h) // 2)
            if got is None:
                return FALSE, f"{r:X} has no bytes in the file ({s.img.where(r)})"
            return (TRUE, "read from the file") if got.hex() == h else (FALSE, f"the file has {got.hex()}")
        if kind == "import":
            slot = s.thunks.get(r, r)
            if slot not in s.imports:
                return FALSE, f"{r:X} is not an import slot or thunk"
            lib, n = s.imports[slot]
            ok = b.strip() in (n, short(n), f"{lib}!{n}", f"{lib}!{short(n)}")
            return (TRUE, "read from the import table") if ok else (FALSE, f"it is {lib}!{short(n)}")
        want = b.strip()
        if len(want) >= 2 and want[0] == want[-1] == '"':
            want = want[1:-1]
        raw = s.img.read(r, 2 * len(want) + 2) or b""
        if raw.startswith(want.encode() + b"\0") or raw.startswith(want.encode("utf-16le") + b"\0\0"):
            return TRUE, "read from the file"
        return FALSE, f"the file has {s.img.text_at(r) or 'no text there'}"
    except Fail as e:
        return BAD, str(e)


def collect(paths):
    """[(file, line, target or None, claim text)]"""
    out = []
    for p in paths:
        if not os.path.exists(p):
            raise Fail(f"{p} does not exist")
        files = [p] if os.path.isfile(p) else sorted(
            os.path.join(dp, f) for dp, _, fn in os.walk(p) for f in fn if f.lower().endswith((".md", ".txt", ".rst")))
        for f in files:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    for m in LINE.finditer(line):
                        out.append((f, n, m[1], m[2].strip()))
    return out
