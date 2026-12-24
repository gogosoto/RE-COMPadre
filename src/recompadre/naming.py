"""Makes decompiled code easier for a person to read: names for functions, and plain expressions in place of raw ones.

Names are only words. No claim is ever checked with one. Each comes with how it is known: "sure" when the program itself says it
(a symbol, an error message that starts with the function's own name), "class" when a class table gives the class but not the
function's own name, "guess" for everything we worked out."""
import bisect
import collections
import json
import os
import re
import struct

from .index import CALL, LEA, READ
from .util import Lock, atomic, clean

FORMAT = 1
TEXT = re.compile(rb"[\x20-\x7e\t]{4,}(?=\0)")
MSG = re.compile(r"([A-Za-z_]\w*::~?[A-Za-z_]\w*)(?:\(\))?(?=$| - |: | )")
CLASS = re.compile(r"[A-Za-z_][\w:<>, *&]{2,120}$")
DULL = re.compile(r"(?i)out of memory|assert|null pointer|invalid|^error")
SURE = {"yours": "yours", "symbol": "sure", "message": "sure", "entry": "sure", "class": "class", "make": "guess", "text": "guess", "near": "guess", "place": "guess"}


class Names:
    """names: {address: (name, kind, why)}. texts: {address: text}. uses: {function: [text address]}"""

    def __init__(self, c):
        self.c, ix = c, c.ix
        self.starts = [b for b, p in zip(ix.fstart, ix.fparent) if b == p]
        self.isstart = set(self.starts)
        self.data = [(s.rva, bytes(c.img.d[s.raw:s.raw + s.rawsize])) for s in c.img.sections if not s.exec and s.rawsize]
        self.lo = [x[0] for x in self.data]
        self.texts = {r + m.start(): m[0].decode("latin1") for r, b in self.data for m in TEXT.finditer(b)}
        self.tstart = sorted(self.texts)
        self.at = dict(c.img.bases()) if c.img.arch == "ppc" else {}
        p = os.path.join(c.work, f"names-{FORMAT}.json")
        if not os.path.isfile(p):
            with Lock(p):
                if not os.path.isfile(p):
                    found, uses = self._find()
                    atomic(p, json.dumps({"names": {f"{f:x}": v for f, v in found.items()}, "uses": {f"{f:x}": v for f, v in uses.items()}}))
        with open(p, encoding="utf-8") as f:
            j = json.load(f)
        self.uses = {int(f, 16): v for f, v in j["uses"].items()}
        for a in {a for v in self.uses.values() for a in v} - self.texts.keys():   # a text that begins inside a longer run of letters: found while the names were worked out, so not in the list above when they are read back
            self.texts[a] = self.text(a) or ""
        self.names = {int(f, 16): tuple(v) for f, v in j["names"].items()}
        for f, n in c.names.items():
            saved = c.cfg.get("names", {}).get(f"{f:x}")
            self.names[f] = (clean(n), "yours", "saved with `name`: " + clean(str(saved.get("why", "")))) if saved else (clean(n), "symbol", "the program's own symbol")

    def text(self, a):
        """the text at a, also when a byte that looks like a letter stands right before it; or None"""
        i = bisect.bisect_right(self.tstart, a) - 1
        if i < 0:
            return None
        s = self.tstart[i]
        t = self.texts[s]
        return t[a - s:] if a - s <= len(t) - 4 else None

    def word(self, a):
        i = bisect.bisect_right(self.lo, a) - 1
        if i >= 0:
            r, b = self.data[i]
            if a + 4 <= r + len(b):
                return struct.unpack_from(">I" if self.c.img.arch == "ppc" else "<I", b, a - r)[0]
        return None

    # ------------------------------------------------------------ finding names
    def _find(self):
        c, ix, texts = self.c, self.c.ix, self.texts
        names, uses, calls, lea = {}, collections.defaultdict(list), [], collections.defaultdict(set)

        def put(f, n, kind, why):
            if f in self.isstart and f not in names and f not in c.names:
                names[f] = [n, kind, why]
        for f in self.starts:
            for a0, a1 in ix.parts(f):
                for _, t, k, _, _ in ix.out(a0, a1):
                    if k == CALL:
                        calls.append((f, t))
                    elif k in (LEA, READ) and not c.img.is_code(t):
                        if k == LEA:
                            lea[t].add(f)
                        a = t if t in texts else self.word(t)
                        a = a - c.base if a is not None and a != t else a
                        if a is not None and a not in texts and self.text(a):
                            texts[a] = self.text(a)              # a text that begins inside a longer run of letters
                        if a in texts and a not in uses[f]:
                            uses[f].append(a)
        uses = {f: v for f, v in uses.items() if v}

        # 1. a message that starts with Class::method: only when one function uses that name, and it uses no other
        by_name, by_fn = collections.defaultdict(set), collections.defaultdict(dict)
        for f, v in uses.items():
            for a in v:
                m = MSG.match(texts[a])
                if m:
                    by_name[m[1]].add(f)
                    by_fn[f].setdefault(m[1], a)
        for f, ns in by_fn.items():
            n, a = next(iter(ns.items()))
            if len(ns) == 1 and len(by_name[n]) == 1:
                put(f, n, "message", "its own message says so: " + json.dumps(texts[a][:90]))

        # 2. class tables
        if c.img.arch == "ppc":
            self._classes(put, names, lea, calls)
        named = dict(names)

        # 3. guesses. The only function that uses a text; a function only one other calls; a function in the middle of a class
        users, copies = collections.defaultdict(set), collections.Counter(texts.values())
        for f, v in uses.items():
            for a in v:
                users[a].add(f)
        for f in self.starts:
            own = [(slug(texts[a]), a) for a in uses.get(f, ()) if len(users[a]) == 1 and copies[texts[a]] == 1 and not DULL.search(texts[a])]
            own = sorted(((s, a) for s, a in own if s), key=lambda q: (not re.search(r"[A-Z_]", q[0][1:]), -len(q[0]), q[1]))
            if own:
                put(f, "about_" + own[0][0], "text", "the only function that uses the text " + json.dumps(texts[own[0][1]][:80]))
        callers, n = collections.defaultdict(set), collections.Counter()
        for f, t in calls:
            if t != f:
                callers[t].add(f)
        for f in self.starts:
            g = next(iter(callers[f])) if len(callers[f]) == 1 else None
            p = named.get(g, [None])[0] or c.names.get(g)
            if p and f not in names and f not in c.names:
                n[g] += 1
                put(f, f"{p}_helper{n[g]}", "near", f"only {p} calls it")
        group = lambda f: named[f][0].rsplit("::", 1)[0] if f in named and "::" in named[f][0] else None      # noqa: E731
        before = None
        for i, f in enumerate(self.starts):
            g = group(f)
            if g:
                if before is not None and before[1] == g and i - before[0] <= 20:
                    for x in self.starts[before[0] + 1:i]:
                        put(x, f"{g}::part_{x:X}", "place", f"it sits between two functions of {g}, and a class's code is usually kept together")
                before = (i, g)

        same = collections.Counter(v[0] for v in names.values())
        for f, v in names.items():
            if same[v[0]] > 1:                                   # several functions under one name: the address makes each one unique
                v[0] += f"_{f:X}"
        return names, uses

    def _classes(self, put, names, lea, calls):
        """the class tables a CodeWarrior C++ game carries: [class record, offset, function, function ...]. The class record names the class and its bases"""
        info, tables = {}, []
        for r, b in self.data:
            w = struct.unpack(f">{len(b) // 4}I", b[:len(b) // 4 * 4])
            for i in range(len(w) - 1):
                if w[i] in self.texts and CLASS.match(self.texts[w[i]]) and (w[i + 1] == 0 or self.word(w[i + 1]) is not None):
                    info[r + 4 * i] = (self.texts[w[i]], w[i + 1])
        for r, b in self.data:
            w = struct.unpack(f">{len(b) // 4}I", b[:len(b) // 4 * 4])
            for i in range(len(w) - 2):
                if w[i] in info and (w[i + 1] == 0 or w[i + 1] >= 0xFFFF0000):
                    k = i + 2
                    while k < len(w) and (w[k] in self.isstart or w[k] == 0 and k + 1 < len(w) and w[k + 1] in self.isstart):
                        k += 1
                    if k > i + 2:
                        tables.append((r + 4 * i, w[i], -(w[i + 1] - (1 << 32)) if w[i + 1] else 0, w[i + 2:k]))

        def bases(t, seen=()):
            """every class t comes from, nearest first"""
            out, p = [], info[t][1]
            while p and len(out) < 32:
                x = self.word(p)
                if not x or x not in info or x in seen:
                    break
                out.append(x)
                p += 8
            return out + [y for x in out for y in bases(x, (*seen, t, x))] if len(seen) < 24 else out
        up = {t: bases(t) for _, t, _, _ in tables}
        first = {t: fs for _, t, off, fs in tables if not off}
        own = collections.defaultdict(list)
        for _, t, off, fs in tables:
            for n, f in enumerate(fs):
                if f:
                    own[f].append((t, off, n))
        # the function most first entries call is the one that gives memory back, so those first entries are destructors
        callees = collections.defaultdict(set)
        for f, t in calls:
            callees[f].add(t)
        frees = collections.Counter(t for fs in first.values() if fs[0] for t in callees[fs[0]])
        free = frees.most_common(1)[0][0] if len(first) >= 8 and frees else None
        # a name a message gives to one entry holds for the same entry in every class of that family
        family, word = collections.defaultdict(set), {}
        root = lambda t, n: next((x for x in reversed([t, *up[t]]) if len(first.get(x, ())) > n), t)      # noqa: E731
        for f, v in own.items():
            if names.get(f, [0, 0])[1] == "message":
                for t, off, n in v:
                    if not off and names[f][0].rsplit("::", 1)[0] in {info[x][0] for x in (t, *up[t])}:
                        family[root(t, n), n].add(names[f][0].rsplit("::", 1)[1])
        for k, v in family.items():
            if len(v) == 1:
                word[k] = next(iter(v))                          # the same place in the table is the same function, whatever the class
        for f, v in own.items():
            ts = {t for t, _, _ in v}
            top = [x for x in v if not ts & set(up[x[0]])]
            t, off, n = top[0]
            also = sorted({info[x[0]][0] for x in top} - {info[t][0]})
            if also:                                             # several classes share it: it belongs to the class they all come from
                t = next((x for x in up[t] if all(x == y[0] or x in up[y[0]] for y in top)), t)
            cls = info[t][0]
            what = "~" + re.sub(r"<.*", "", cls.rsplit("::", 1)[-1]) if n == 0 and not off and free in callees[f] else word.get((root(t, n), n)) if t in first and not off else None
            put(f, f"{cls}::{what or ('' if not off else f'base{off:X}_') + f'virtual{n}'}", "entry" if what else "class",
                f"entry {n} in the class table of {cls}" + (", where the function that takes an object apart stands" if what and what[0] == "~" else ", an entry that a message of the same family names" if what else "") + (f", shared by {', '.join(also[:3])}" + (f" and {len(also) - 3} more" if len(also) > 3 else "") if also else ""))
        makes = collections.defaultdict(set)
        for a, t, off, _ in tables:
            for f in lea.get(a, ()):
                makes[f].add(t)
        for f, ts in makes.items():
            low = [t for t in ts if all(x == t or x in up[t] for x in ts)]
            if len(low) == 1:
                put(f, info[low[0]][0] + "::construct", "make", f"it puts the class table of {info[low[0]][0]} in place")

    # ------------------------------------------------------------ rewriting code
    def show(self, f):
        return self.names[f][0] if f in self.names else f"sub_{f:X}"

    def code(self, lines, f):
        """the C of function f, in plainer words. The meaning of a line is never changed, only how it is written"""
        c, whole = self.c, "\n".join(lines)
        this = f in self.names and self.names[f][1] in ("class", "entry")
        spots = collections.defaultdict(set)
        for r, a in re.findall(r"\bunknown_ppc32_r(\d+)_([0-9a-f]+)", whole):
            spots[r].add(a)

        def base(m):
            """register 13 or 2, plus or minus a number: a fixed address"""
            r = int(m[1])
            if r not in self.at:
                return m[0]
            v = int(m[3], 0) if m[3] else 0
            return f"&{self.at[r] + (v if m[2] == '+' else -v):X}"

        def reg(m):
            r = m[2]
            if r == "1":
                return "stack"
            if m[1]:
                return f"r{r}" + (f"_{m[3].upper()}" if len(spots[r]) > 1 else "")
            n = int(r) - 3
            return m[0] if not 0 <= n <= 7 else "self" if this and not n else f"arg{n if this else n + 1}"

        def spot(m):
            x = int(m[1], 16) - c.base
            if not c.img.sec(x):
                return m[0]
            if x in self.names:
                return "&" + self.names[x][0]
            t = self.text(x)
            if t:
                return keep(json.dumps(t if len(t) <= 100 else t[:100] + "..."))
            return f"&g_{x:X}"

        def number(m):
            v = int(m[2], 16)
            return m[1] + (str(v) if v < 256 else str(v - (1 << 32)) if 0xFFFFFF00 <= v < 1 << 32 else m[2])

        held = []

        def keep(x):
            """text in quotes is put aside, so that nothing below rewrites what stands inside it"""
            held.append(x)
            return f"\0{len(held) - 1}\0"
        out = []
        for t in lines:
            if t.startswith("// assumes"):
                n = re.search(r"at (\d+) calls? with inferred", t)
                if n:
                    out.append(f"// The arguments of {n[1]} call(s) below are worked out, not certain.")
                continue
            if t.lstrip().startswith(("asm {", "//")):
                out.append(t)
                continue
            t = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: keep(m[0]), t)
            t = t.replace(" /* arguments inferred */", "").replace("/* unknown arguments */", "?")
            if c.img.arch == "ppc":
                t = re.sub(r"\b(?:unknown_)?ppc32_r(13|2)(?:_[0-9a-f]+)?\b(?: ([+-]) (0x[0-9a-f]+|\d+))?", base, t)
                t = re.sub(r"\b(unknown_)?ppc32_r(\d+)(?:_([0-9a-f]+))?\b", reg, t)
                t = re.sub(r"\bunknown_ppc_(f\d+)_[0-9a-f]+\b", r"\1", t)
                t = re.sub(r"\bunknown_ppc_(cr\d)_(\w+?)_[0-9a-f]+\b", r"\1.\2", t)
            t = re.sub(r"\bg_([0-9A-F]{5,16})\b", lambda m: self.names[int(m[1], 16)][0] if int(m[1], 16) in self.names else m[0], t)
            t = re.sub(r"&([0-9A-F]{5,16})\b(?: [\w.:~<>]+(?= [,);]))?", spot, t)
            t = re.sub(r"\b0x([0-9a-f]{7,16})\b", spot, t)
            t = re.sub(r"\bsub_([0-9A-Fa-f]{5,16})\b", lambda m: self.show(int(m[1], 16)), t)
            t = virtual(fields(t))
            t = re.sub(r"__shift_left32\(([^(),]+), ([^(),]+)\)", r"(\1 << (\2))", t)
            t = re.sub(r"(^|[^\w])(?<![&|^] )(0x[0-9a-f]+)\b", number, t)
            t = re.sub(r"\b(u?)int(8|16|32|64)_t\b", lambda m: ("u" if m[1] else "s") + m[2], t)
            out.append(re.sub("\0(\\d+)\0", lambda m: held[int(m[1])], t))
        return out

    def cut(self, f, lines):
        """[text] without the code of another function that the second engine ran on into, and whether anything was cut.
        lines are (address, text). A function that ends by jumping into another one makes the engine read on there"""
        parts = self.c.ix.parts(f)
        keep, away, cuts, depth, floor = [], False, 0, 0, 0
        for sa, x in lines:
            d0 = depth
            depth += x.count("{") - x.count("}")
            if sa is not None:
                was, away = away, not any(p <= sa < q for p, q in parts)
                if away and not was:
                    g = self.c.fn(sa)
                    keep.append(x[:len(x) - len(x.lstrip())] + f"return {self.show(g[0]) if g else f'sub_{sa:X}'}(...);   // it jumps there and does not come back")
                    cuts, floor = cuts + 1, d0
            if not away:
                keep.append(x)
            elif sa is None and x.strip().startswith("}") and d0 <= floor:
                keep.append(x)                                   # it closes a block that this function opened
                floor = depth
        while keep and cuts and sum(x.count("{") - x.count("}") for x in keep) > 0:
            keep.append("}")
        return keep, cuts > 0

    def file(self, f):
        """where save puts a function: a folder per class, a file per name"""
        if f not in self.names:
            return f"unnamed/{f >> 16:04X}/sub_{f:X}.c"
        n, kind, _ = self.names[f]
        def safe(x):
            """a name from the program as a file name that is safe everywhere: no way out of the folder, no name Windows keeps for itself"""
            x = re.sub(r"[^\w.~-]", "_", x)[:90].strip(".") or "_"
            return x + "_" if re.fullmatch(r"(?i)con|prn|aux|nul|com\d|lpt\d", x.split(".")[0]) else x
        cls = n.rsplit("::", 1)[0] if "::" in n else "guessed" if SURE[kind] == "guess" else "named"
        return f"{safe(cls)}/{safe(n.rsplit('::', 1)[-1])}.c"


def slug(x):
    """a text as a name, or None when it does not say enough"""
    if re.fullmatch(r"[A-Za-z_][\w:.\-]{3,48}", x) and not re.fullmatch(r"[a-z]+|[A-Z]+", x):
        return re.sub(r"\W+", "_", x).strip("_")
    w = [v for v in re.findall(r"[A-Za-z][A-Za-z0-9]+", x) if len(v) > 1][:5]
    return "_".join(w).lower()[:48] if len(w) >= 2 and sum(map(len, w)) >= 8 else None


KIND = {"uint32_t": "field", "int32_t": "field", "uint8_t": "byte", "int8_t": "byte", "uint16_t": "half", "int16_t": "half", "uint64_t": "quad", "int64_t": "quad", "float": "float", "double": "double"}
LOAD = re.compile(r"\*\((u?int(?:8|16|32|64)_t|float|double)\*\)")


def close(t, i):
    """the place just after the bracket that closes the one at i, or None"""
    d = 0
    for k in range(i, len(t)):
        d += (t[k] == "(") - (t[k] == ")")
        if not d:
            return k + 1
    return None


def simple(x):
    """no operator outside brackets"""
    d = 0
    for ch in x:
        d += (ch == "(") - (ch == ")")
        if d < 0 or not d and ch in " *!~?" or not d and ch == '"':
            return False
    return bool(x) and x[0] != "("


def fields(t):
    """*(uint32_t*)(x + 0x10) as x->field_10"""
    for m in reversed(list(LOAD.finditer(t))):
        i, what = m.end(), KIND[m[1]]
        if t[i:i + 1] == "(":
            j = close(t, i)
            x = t[i + 1:j - 1] if j else ""
        else:
            n = re.match(r"&?[A-Za-z_][\w:]*", t[i:])
            j, x = (i + n.end(), n[0]) if n else (None, "")
        if not j or not x:
            continue
        n = re.fullmatch(r"(.+?) ([+-]) (0x[0-9a-f]+|\d+)", x)
        b, v = (n[1], int(n[3], 0) * (1 if n[2] == "+" else -1)) if n else (x, 0)
        if not simple(b):
            continue
        if b == "stack":
            new = f"local_{-v:X}" if v < 0 else f"stack_{v:X}"
        elif b[0] == "&":
            g = re.fullmatch(r"&g_([0-9A-F]+)", b)
            if v and not g:
                continue
            new = f"g_{int(g[1], 16) + v:X}" if g else b[1:]
        elif v < 0:
            continue
        else:
            new = f"{b}->{what}_{v:X}"
        t = t[:m.start()] + new + t[j:]
    return t


def virtual(t):
    """a call through an object's class table, by the entry's number, the same number the class table names use"""
    while True:
        i = t.find("((uint32_t (*)())(")
        if i < 0:
            return t
        a, b = i + len("((uint32_t (*)())"), None
        b = close(t, a)
        if not b or t[b:b + 2] != ")(":
            return t
        e = close(t, b + 1)
        if not e:
            return t
        x = re.sub(r" & 0xfffffffc$", "", t[a + 1:b - 1])
        args = t[b + 2:e - 1]
        m = re.fullmatch(r"(.+)->field_(\w+)->field_(\w+)", x)
        if m and int(m[3], 16) >= 8 and (args == m[1] or args.startswith(m[1] + ", ")):
            new = f"{m[1]}->virtual{int(m[3], 16) // 4 - 2}({args[len(m[1]) + 2:]})"
        else:
            new = f"CALL({x})({args})"
        t = t[:i] + new + t[e:]
