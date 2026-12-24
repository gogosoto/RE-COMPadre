"""save DIR on a native program: the whole program as a folder. Every function's C comes from the second engine;
our reader lists what it calls, and each file says whether the two agree."""
import base64
import contextlib
import json
import os
import re
import sys
import tempfile

from .index import CALL, JMP
from .util import Fail, clean

TEXT = re.compile(rb"[\x20-\x7e\t]{4,}(?=\0)")
NAME = re.compile(r"\b(sub|g)_([0-9a-f]{7,16})\b")


def run(c, a, say):
    d = os.path.abspath(a.dir)
    if os.path.lexists(d) and (os.path.islink(d) or not os.path.isdir(d) or os.listdir(d)):
        raise Fail(f"{a.dir} already has something in it. Give a new or empty folder")
    z, ix = c.z, c.ix
    z.prepare()
    with tempfile.TemporaryDirectory(dir=c.work) as t:             # zword refuses to write over a file, so it gets a fresh name
        z._run(["sweep-export", z.sha, "--output", os.path.join(t, "all.tsv"), "--store", z.store])
        with open(os.path.join(t, "all.tsv"), encoding="utf-8") as f:
            theirs = {z.r(r[0]): (r[1], base64.b64decode(r[2]).decode("utf-8", "replace")) for r in (x.split("\t") for x in f)}
    os.makedirs(os.path.join(d, "code"), exist_ok=True)

    def table(name, head):
        f = open(os.path.join(d, name), "x", encoding="utf-8", newline="\n")
        f.write("\t".join(head) + "\n")
        return f
    count = {"agree": 0, "differ": 0, "partial": 0, "missing": 0}
    mine = [b for b, p in zip(ix.fstart, ix.fparent) if b == p]
    todo, filled = sum(1 for lo in mine if theirs.get(lo, ("missing",))[0] != "complete"), 0
    with table("functions.tsv", ["start", "end", "bytes", "c", "calls_check", "calls", "called_from", "name"]) as ft, \
            table("calls.tsv", ["site", "from", "to", "kind"]) as ct:
        for lo in mine:
            parts = ix.parts(lo)
            hi = c.fn(lo)[1]
            out = [(s, t, k) for a0, a1 in parts for s, t, k, _, _ in ix.out(a0, a1) if k in (CALL, JMP) and not any(x <= t < y for x, y in parts)]
            for s, t, k in out:
                ct.write(f"{s:X}\t{lo:X}\t{t:X}\t{'call' if k == CALL else 'jump'}\n")
            calls = sorted({t for _, t, k in out if k == CALL})
            status, code = theirs.get(lo, ("missing", ""))
            lack = [t for t in calls if f"sub_{z.a(t)[2:]}" not in code and (t not in c.names or c.names[t] not in code)]
            check = status if status != "complete" else "differ" if lack else "agree"
            code, left = NAME.sub(lambda m: f"{m[1]}_{int(m[2], 16) - c.base:X}", code), 0
            if status != "complete":                             # one question to zword per function: it says which instruction each gap stands for
                with contextlib.suppress(Fail):
                    dd = c.decompile(lo)
                    code, left = "\n".join(x for _, x in dd["lines"]), dd["blanks"]
                    filled += dd["vec"]
                todo -= 1
                if todo % 500 == 0:
                    print(f"filling in gaps: {todo:,} functions to go", file=sys.stderr, flush=True)
            count[check if check in count else "partial"] += 1
            users = sum(1 for x in ix.to(lo) if x[2] in (CALL, JMP) and not any(p <= x[1] < q for p, q in parts))
            name = clean(c.names.get(lo, ""))                     # names come from the program: no line breaks or tabs into our lists
            ft.write(f"{lo:X}\t{hi:X}\t{sum(q - p for p, q in parts)}\t{status}\t{check}\t{len(calls)}\t{users}\t{name}\n")
            folder = os.path.join(d, "code", f"{lo >> 16:04X}")
            os.makedirs(folder, exist_ok=True)
            head = [f"// {lo:X}-{hi:X}  {name}".rstrip(),
                    f"// C from the second engine: {status}. Calls our reader found: {', '.join(f'{t:X}' for t in calls) or 'none'}",
                    "// " + {"agree": "Both readers agree on every call.", "differ": "CHECK: the C does not show the call(s) to " + ", ".join(f"{t:X}" for t in lack) + ". That is code that can never run, or a mistake by one reader. Settle it with asm.",
                             "missing": "The second engine gave no C for this function. Use asm."}.get(
                                 check, "The second engine has no C for some instructions here (mostly maths on decimal numbers). They stand in their place as asm { ... }."
                                 + (f" {left} could not be placed: read asm for the whole function." if left else "")),
                    f"// Called or jumped to from {users} place(s)."]
            away = sorted({t for _, t, k in out if k == JMP})
            if away:                                             # the second engine follows such a jump, so its C can run on into the other function
                head.append("// CHECK: it leaves by jumping to " + ", ".join(f"{t:X}" for t in away) + ". C below that jump can belong to the function it jumps to. asm shows where this one ends.")
            with open(os.path.join(folder, f"{lo:X}.c"), "x", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(head) + "\n" + code + ("" if code.endswith("\n") else "\n"))
    n = 0
    with table("strings.tsv", ["address", "used_at", "text"]) as st:
        for s in c.img.sections:
            if s.exec or not s.rawsize:
                continue
            for m in TEXT.finditer(c.img.d[s.raw:s.raw + s.rawsize]):
                r = s.rva + m.start()
                st.write(f"{r:X}\t{' '.join(f'{x[1]:X}' for x in list(ix.to(r))[:8])}\t{json.dumps(m[0].decode('latin1'))}\n")
                n += 1
    extra = sorted(set(theirs) - set(ix.fstart))
    lines = [f"{c.img.name}, SHA-256 {c.cfg['sha256']}",
             f"{len(mine):,} functions. For {count['agree']:,} the second engine gave whole C and both readers agree on every call.",
             f"For {count['differ']:,} the C does not show a call our reader found: check those with asm.",
             f"For {count['partial']:,} the second engine has no C for some instructions ({filled:,} in all). Each stands in its place as asm {{ ... }}. For {count['missing']:,} it gave no C at all.",
             f"{n:,} text strings.",
             "",
             "code/XXXX/ADDRESS.c   one file per function, sorted into folders by the top of its address",
             "functions.tsv         every function: where it is, how the C came out, how many calls in and out",
             "calls.tsv             every call and jump from one function to another, as our reader found it",
             "strings.tsv           every text string, and up to 8 places that use it",
             "",
             "The C is a reading aid, not source code. It has no real names and no types.",
             "This folder holds code from the program. It belongs to whoever owns the program: keep it out of public places."]
    if extra:
        lines.insert(5, f"The second engine also has {len(extra)} function start(s) our reader does not: " + ", ".join(f"{x:X}" for x in extra[:8]))
    with open(os.path.join(d, "README.txt"), "x", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    say(f"saved to {d}")
    for x in lines[1:5 + bool(extra)]:
        say(x)
    say("Open README.txt there first.")
