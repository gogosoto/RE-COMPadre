"""save DIR on a native program: the whole program as a folder. Every function's C comes from the second engine;
our reader lists what it calls, and each file says whether the two agree."""
import base64
import contextlib
import json
import os
import re
import sys
import tempfile
import zlib

from . import naming
from .index import CALL, JMP
from .util import Fail

NAME = re.compile(r"\b(sub|g)_([0-9a-f]{7,16})\b")


def run(c, a, say):
    d = os.path.abspath(a.dir)
    log = os.path.join(c.work, "save-unfinished.tsv")            # a save that was cut off: its folder and the saved names, then a line per function written
    mark = f"{d}\t{zlib.crc32(json.dumps(c.cfg.get('names', {}), sort_keys=True).encode()):x}\n"
    done, new = {}, "x"
    if os.path.isfile(log) and os.path.isdir(os.path.join(d, "code")) and not os.path.islink(d):
        with open(log, encoding="utf-8") as f:
            if f.readline() == mark:
                done, new = {int(x[0], 16): x[1:] for x in (r[:-1].split("\t") for r in f if r.endswith("\n")) if len(x) == 4}, "w"
    if new == "x" and os.path.lexists(d) and (os.path.islink(d) or not os.path.isdir(d) or os.listdir(d)):
        raise Fail(f"{a.dir} already has something in it. Give a new or empty folder")
    z, ix = c.z, c.ix
    z.prepare()
    with tempfile.TemporaryDirectory(dir=c.work) as t:             # zword refuses to write over a file, so it gets a fresh name
        z._run(["sweep-export", z.sha, "--output", os.path.join(t, "all.tsv"), "--store", z.store])
        with open(os.path.join(t, "all.tsv"), encoding="utf-8") as f:
            theirs = {z.r(r[0]): (r[1], base64.b64decode(r[2]).decode("utf-8", "replace")) for r in (x.split("\t") for x in f)}
    os.makedirs(os.path.join(d, "code"), exist_ok=True)
    files, taken = {}, set()

    def table(name, head):
        f = open(os.path.join(d, name), new, encoding="utf-8", newline="\n")
        f.write("\t".join(head) + "\n")
        return f
    count = {"agree": 0, "differ": 0, "partial": 0, "missing": 0}
    names = naming.Names(c)
    mine, show = names.starts, names.show
    todo, filled, cuts = sum(1 for lo in mine if theirs.get(lo, ("missing",))[0] != "complete"), 0, 0
    some = lambda v, n: ", ".join(show(x) for x in v[:n]) + (f" and {len(v) - n} more" if len(v) > n else "")      # noqa: E731
    if done:
        say(f"going on with the save that was cut off: {len(done):,} of {len(mine):,} functions are there already")
    with table("functions.tsv", ["start", "end", "bytes", "c", "calls_check", "calls", "called_from", "name", "file"]) as ft, \
            table("calls.tsv", ["site", "from", "to", "kind", "from_name", "to_name"]) as ct, \
            open(log, "w", encoding="utf-8", buffering=1) as lf:
        lf.write(mark + "".join(f"{lo:X}\t" + "\t".join(v) + "\n" for lo, v in done.items()))
        for lo in mine:
            parts = ix.parts(lo)
            hi = c.fn(lo)[1]
            out = [(s, t, k) for a0, a1 in parts for s, t, k, _, _ in ix.out(a0, a1) if k in (CALL, JMP) and not any(x <= t < y for x, y in parts)]
            for s, t, k in out:
                ct.write(f"{s:X}\t{lo:X}\t{t:X}\t{'call' if k == CALL else 'jump'}\t{show(lo)}\t{show(t)}\n")
            calls = sorted({t for _, t, k in out if k == CALL})
            away = sorted({t for _, t, k in out if k == JMP})
            status, code = theirs.get(lo, ("missing", ""))
            lack = [t for t in calls if f"sub_{z.a(t)[2:]}" not in code and (t not in c.names or c.names[t] not in code)]
            check = status if status != "complete" else "differ" if lack else "agree"
            old = done.get(lo)                                   # written before the save was cut off: its file stays as it is
            code, left, vec, cut = NAME.sub(lambda m: f"{m[1]}_{int(m[2], 16) - c.base:X}", code).split("\n"), 0, *((int(old[0]), int(old[1])) if old else (0, 0))
            if not old and (status != "complete" or away):       # one question to zword per function: it says which instruction each line comes from
                with contextlib.suppress(Fail):
                    dd = c.decompile(lo)
                    code, left, vec = [x for _, x in dd["lines"]], dd["blanks"], dd["vec"]
                    if away:
                        code, cut = names.cut(lo, dd["lines"])
                if (todo - 1) % 500 == 0 and status != "complete":
                    print(f"filling in gaps: {todo - 1:,} functions to go", file=sys.stderr, flush=True)
            filled, cuts, todo = filled + vec, cuts + cut, todo - (status != "complete")
            count[check if check in count else "partial"] += 1
            by = [x for x in ix.to(lo) if x[2] in (CALL, JMP) and not any(p <= x[1] < q for p, q in parts)]
            who = sorted({c.fn(x[1])[0] for x in by if c.fn(x[1])})
            name, kind, why = names.names.get(lo, ("", "", ""))
            path = old[2] if old else names.file(lo)
            if not old and path.lower() in taken:                            # two names that differ only in a sign or in upper and lower case
                path = f"{path[:-2]}_{lo:X}.c"
            taken.add(path.lower())
            files[lo] = path
            ft.write(f"{lo:X}\t{hi:X}\t{sum(q - p for p, q in parts)}\t{status}\t{check}\t{len(calls)}\t{len(by)}\t{name}\tcode/{path}\n")
            if old:
                continue
            texts = [json.dumps(names.texts[x][:80]) for x in names.uses.get(lo, ())]
            head = [f"// {show(lo)}", f"// {lo:X}-{hi:X}, {sum(q - p for p, q in parts)} bytes",
                    "// Name: " + ({"sure": "from the program itself, ", "class": "the class is from the program itself, the number is ours: ", "guess": "a guess, ", "yours": ""}[naming.SURE[kind]] + why if name else "none. The program does not say what this function is called")]
            if who:
                head.append("// Called by: " + some(who, 6))
            if calls:
                head.append("// Calls: " + some(calls, 10))
            if texts:
                head.append("// Text it uses: " + ", ".join(texts[:12]) + (f" and {len(texts) - 12} more" if len(texts) > 12 else ""))
            head.append("// " + {"agree": "Both readers agree on every call.", "differ": "CHECK: the C does not show the call(s) to " + some(lack, 9) + ". That is code that can never run, or a mistake by one reader. Settle it with asm.",
                                 "missing": "The second engine gave no C for this function. Use asm."}.get(
                                     check, "The second engine has no C for some instructions here. " + (
                                         "RE-COMPadre wrote those lines: maths on decimal numbers as C, the rest as asm { ... }. In them, f0 to f31 and r0 to r31 are the processor's own registers."
                                         if c.img.arch == "ppc" else "They stand in their place as asm { ... }.")
                                     + (f" {left} could not be placed: read asm for the whole function." if left else "")
                                     + (" It stops at a jump table (__jump_indirect): the code of the cases is missing here. Read it with asm." if hi - lo > 16 and any("__jump_indirect(" in x for x in code) else "")))
            if away:                                             # the second engine follows such a jump, so its C can run on into the other function
                head.append(f"// It leaves by jumping to {some(away, 6)}." + (" The code of that function is cut from the C below." if cut else " C below that jump can belong to the function it jumps to."))
            os.makedirs(os.path.dirname(os.path.join(d, "code", path)), exist_ok=True)
            with open(os.path.join(d, "code", path), new, encoding="utf-8", newline="\n") as f:
                f.write("\n".join([*head, "", *names.code(code, lo)]).rstrip("\n") + "\n")
            lf.write(f"{lo:X}\t{vec}\t{int(cut)}\t{path}\n")
    sure = index_file(d, names, files, c, new)
    n = 0
    with table("strings.tsv", ["address", "used_at", "text"]) as st:
        for s in c.img.sections:
            if s.exec or not s.rawsize:
                continue
            for m in naming.TEXT.finditer(c.img.d[s.raw:s.raw + s.rawsize]):
                r = s.rva + m.start()
                st.write(f"{r:X}\t{' '.join(f'{x[1]:X}' for x in list(ix.to(r))[:8])}\t{json.dumps(m[0].decode('latin1'))}\n")
                n += 1
    extra = sorted(set(theirs) - set(ix.fstart))
    lines = [f"{c.img.name}, SHA-256 {c.cfg['sha256']}",
             f"{len(mine):,} functions. For {count['agree']:,} the second engine gave whole C and both readers agree on every call.",
             f"For {count['differ']:,} the C does not show a call our reader found: check those with asm.",
             f"For {count['partial']:,} the second engine has no C for some instructions ({filled:,} in all). RE-COMPadre wrote each of those in its place. For {count['missing']:,} it gave no C at all.",
             f"Names: {sure['sure'] + sure['yours']:,} functions have a name the program itself gives. For {sure['class']:,} it gives the class only. For {sure['guess']:,} the name is a guess. {len(mine) - sum(sure.values()):,} have none.",
             f"{n:,} text strings.",
             "",
             "INDEX.md              every folder and every named function: start here",
             "code/CLASS/NAME.c     one file per function, in a folder for its class. Without a name: code/unnamed/XXXX/sub_ADDRESS.c",
             "names.tsv             every name, how sure it is, and how it is known",
             "functions.tsv         every function: where it is, how the C came out, how many calls in and out",
             "calls.tsv             every call and jump from one function to another, as our reader found it",
             "strings.tsv           every text string, and up to 8 places that use it",
             "",
             "How to read the C: x->field_10 is the number kept 0x10 bytes into x (byte_, half_, float_ for other sizes). g_ADDRESS is a number at a fixed address.",
             "x->virtual5(...) calls entry 5 of x's class table: look for a function named CLASS::virtual5. arg1, arg2 are what the function is given.",
             "",
             "The C is a reading aid, not source code. The names of fields and variables are ours, and there are no real types.",
             "This folder holds code from the program. It belongs to whoever owns the program: keep it out of public places."]
    if extra:
        lines.insert(6, f"The second engine also has {len(extra)} function start(s) our reader does not: " + ", ".join(f"{x:X}" for x in extra[:8]))
    with open(os.path.join(d, "README.txt"), new, encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    os.remove(log)
    say(f"saved to {d}")
    if cuts:
        say(f"In {cuts:,} functions the second engine had read on into the next function. That part is cut.")
    for x in lines[1:6 + bool(extra)]:
        say(x)
    say("Open README.txt there first.")


def index_file(d, names, files, c, new):
    """INDEX.md and names.tsv. Returns how many names there are of each kind"""
    groups, sure = {}, dict.fromkeys(naming.SURE.values(), 0)
    with open(os.path.join(d, "names.tsv"), new, encoding="utf-8", newline="\n") as f:
        f.write("address\tname\tsure\thow_we_know\tfile\n")
        for lo, path in files.items():
            groups.setdefault(path.split("/")[0], []).append(lo)
            if lo in names.names:
                n, kind, why = names.names[lo]
                sure[naming.SURE[kind]] += 1
                f.write(f"{lo:X}\t{n}\t{naming.SURE[kind]}\t{why}\tcode/{path}\n")
    note = {"guessed": "names that are guesses", "named": "names without a class", "unnamed": "no name; sorted into folders by address"}
    order = sorted(groups, key=lambda g: (g in note, g.lower()))
    with open(os.path.join(d, "INDEX.md"), new, encoding="utf-8", newline="\n") as f:
        f.write(f"# {c.img.name}\n\nEvery function is one file under `code/`. A name marked (guess) is ours.\n\n| Folder | Functions | |\n| --- | ---: | --- |\n")
        for g in order:
            f.write(f"| [{g}](code/{g}) | {len(groups[g]):,} | {note.get(g, '')} |\n")
        for g in order:
            if g != "unnamed":
                f.write(f"\n## {g}\n\n")
                for lo in sorted(groups[g], key=lambda x: names.show(x).lower()):
                    f.write(f"- [{names.show(lo)}](code/{files[lo]}) {lo:X}" + (" (guess)" if naming.SURE[names.names[lo][1]] == "guess" else "") + "\n")
    return sure
