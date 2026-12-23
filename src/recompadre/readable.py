"""Folds step-by-step Java, .NET and Android code into expressions a person can read.

zword gives one line per instruction, such as `s0 = getfield(s0, ...)`. Here the temporary stack slots are folded away. Order is kept: a value that
could change (a field read, a call result) is written out before anything that might change it. check() then counts calls, writes and strings; if
one is missing, the caller shows the step-by-step form instead."""
import json
import re

BIN = {"add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%", "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>"}
CMP = {"eq": "==", "ne": "!=", "lt": "<", "ge": ">=", "gt": ">", "le": "<="}
TOK = re.compile(r"\bs\d+\b")


class V:
    """a value: text, how stable it is ('const', 'local' or 'memory'), and whether it needs brackets inside a larger expression"""
    __slots__ = ("t", "k", "atom", "new")

    def __init__(self, t, k="const", atom=True, new=None):
        self.t, self.k, self.atom, self.new = t, k, atom, new

    def __str__(self):
        return self.t if self.atom else f"({self.t})"


def worst(*vs):
    k = [v.k for v in vs]
    return "memory" if "memory" in k else "local" if "local" in k else "const"


def split(t):
    """split at commas that are not inside brackets or quotes"""
    out, deep, start, i, q = [], 0, 0, 0, False
    while i < len(t):
        ch = t[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == '"':
                q = False
        elif ch == '"':
            q = True
        elif ch in "([{":
            deep += 1
        elif ch in ")]}":
            deep -= 1
        elif ch == "," and not deep:
            out.append(t[start:i].strip())
            start = i + 1
        i += 1
    if t[start:].strip():
        out.append(t[start:].strip())
    return out


def tail(t):
    """the arguments inside the last bracket pair of a line"""
    if not t.endswith(")"):
        return []
    deep, q = 0, False
    for i in range(len(t) - 1, -1, -1):
        if t[i] == '"' and t[i - 1] != "\\":
            q = not q
        elif not q:
            deep += (t[i] == ")") - (t[i] == "(")
            if not deep:
                return split(t[i + 1:-1])
    return []


def short(n):
    """com.a.Outer$Inner -> Outer$Inner"""
    return re.split(r"[./](?=[^./]*$)", n)[-1] if n[:1] != "?" else n


def parts(target):
    c, _, m = target.partition("::")
    return short(c), re.sub(r"(\(.*|#\d+)$", "", m), c


def quote(s):
    return json.dumps(s, ensure_ascii=False).replace("\u2028", "\\u2028")


def call(u, args, me):
    """text of a call. args include the receiver when there is one"""
    c, m, full = parts(u.target)
    a = lambda x: ", ".join(v.t for v in x)                              # noqa: E731
    if u.how == "static" or not args:
        return f"{c}.{m}({a(args)})"
    r, rest = args[0], args[1:]
    if m in ("<init>", ".ctor"):
        if r.t == "this":
            return f"{'this' if full == me else 'super'}({a(rest)})"
        return f"{r}.<init>({a(rest)})"
    if u.how == "super" or u.how == "special" and full != me and r.t == "this":
        return f"super.{m}({a(rest)})"
    return f"{r}.{m}({a(rest)})"


class Folder:
    """Java and .NET: both use a stack"""

    def __init__(self, kind, method, uses):
        self.kind, self.m, self.me = kind, method, method.name.split("::")[0]
        self.uses, self.out, self.pend, self.temps, self.news = {u.at: u for u in uses}, [], {}, 0, 0

    # ------------------------------------------------------------------ keeping order
    def temp(self, v):
        self.temps += 1
        self.say(f"t{self.temps} = {v.t}")
        return V(f"t{self.temps}")

    def say(self, t):
        self.out.append(t)

    def settle(self, local=None):
        """something is about to happen: write out what it might change"""
        for k in sorted(self.pend, key=lambda x: int(x[1:])):
            v = self.pend[k]
            if v.k == "memory" and local is None or local and re.search(rf"(?<![\w.]){re.escape(local)}(?!\w)", v.t) and v.k != "const":
                self.pend[k] = self.temp(v)

    def flush(self):
        """end of a block: whatever is left on the stack gets its real name"""
        ks = sorted(self.pend, key=lambda x: int(x[1:]))
        if any(k != j and re.search(rf"\b{k}\b", self.pend[j].t) for k in ks for j in ks):
            for k in ks:
                self.pend[k] = self.temp(self.pend[k])
        seen = {}
        for k in ks:
            v = self.pend[k]
            if v.t != k:
                self.say(f"{k} = {seen[v.new] if v.new in seen else v.t}")
                if v.new:
                    seen[v.new] = k
        self.pend = {}

    def pop(self, tok):
        return self.pend.pop(tok) if tok in self.pend else V(tok)

    def args(self, xs):
        """values for the stack slots named in a line; other arguments are kept as they are"""
        return [self.pop(x) if re.fullmatch(r"s\d+", x) else V(self.local(x), "local") if re.fullmatch(r"l\d+|arg\[\d+\]|local\[\d+\]", x) else V(x) for x in xs]

    def local(self, x):
        if self.m.static or x not in ("l0", "arg[0]"):
            return re.sub(r"arg\[(\d+)\]", r"a\1", re.sub(r"local\[(\d+)\]", r"l\1", x))
        return "this"

    def push(self, dst, v):
        for k in [k for k in self.pend if int(k[1:]) >= int(dst[1:])]:   # overwritten without being used: keep only what it does
            w = self.pend.pop(k)
            if w.k == "memory" and "(" in w.t:
                self.say(w.t)
        self.pend[dst] = v

    # ------------------------------------------------------------------ one instruction
    def line(self, at, mn, t):
        u = self.uses.get(at)
        if "stack unavailable" in t or t.startswith("opaque"):
            self.flush()
            t = re.sub(r"^opaque (?:cil\.)?", "", t)
            self.say(t + (f"  // {u.kind}: {u.target}" if u else ""))
            return
        pre = re.match(r"(/\*.*?\*/)\s*(.*)$", t)
        if pre and not t.startswith("/* constrained"):
            self.flush()
            self.say(pre[1])
            t = pre[2]
        if not t or t == "nop" or t.startswith("/*"):
            return
        m = re.match(r"if (?:cil\.)?([\w.]+)\((.*)\) goto (\w+) else goto \w+$", t)
        if m:
            a = self.args(split(m[2]))
            self.settle()
            self.flush()
            self.say(f"if ({self.cond(m[1], a)}) goto {m[3]}")
            return
        m = re.match(r"\((s\d+(?:, s\d+)*)\) = \((.*)\)$", t)              # dup and friends
        if m or mn == "dup":
            d, src = (split(m[1]), split(m[2])) if m else ([t.split(" = ")[1], t.split(" = ")[0]], [t.split(" = ")[1]] * 2)
            for x in dict.fromkeys(src):
                v = self.pend.get(x) or V(x)
                if not (v.new or v.atom and v.k != "memory"):
                    v = self.temp(v)
                self.pend[x] = v
            v = [self.pend[x] for x in src]
            for x in set(src):
                self.pend.pop(x, None)
            self.pend.update(zip(d, v))
            return
        m = re.match(r"(return|throw)\b\s*(s\d+)?$", t) or re.match(r"(?:cil\.)?(throw|rethrow|endfinally|endfilter)(?:\((s\d+)?\))?$", t)
        if m:
            v = self.pop(m[2]) if m[2] else None
            self.settle()
            self.flush()
            self.say(m[1] + (f" {v.t}" if v else ""))
            return
        m = re.match(r"(goto|leave) (\w+)$", t)
        if m:
            self.flush()
            self.say(f"goto {m[2]}")
            return
        if "switch" in mn:
            x = TOK.search(t)
            v = self.pop(x[0]) if x else V("?")
            self.flush()
            self.say(TOK.sub(lambda _: v.t, t, count=1))
            return
        m = re.match(r"discard (s\d+)", t)
        if m or mn in ("pop", "pop2"):
            for x in dict.fromkeys(TOK.findall(t)):
                v = self.pop(x)
                if v.k == "memory" and "(" in v.t:
                    self.settle()
                    self.say(v.t)
            return
        d, eq, r = t.partition(" = ")
        if not eq or not re.fullmatch(r"s\d+|l\d+|local\[\d+\]|arg\[\d+\]", d):
            d, r = None, t
        if d and d[0] != "s":                                            # a local variable is written
            if mn in ("iinc",):
                n = int(tail(r)[1])
                x = self.local(d)
                self.settle(x)
                self.say(f"{x} += {n}" if n >= 0 else f"{x} -= {-n}")
                return
            x = self.local(d)
            v = self.args([TOK.findall(r)[-1]])[0]
            self.settle(x)
            if v.k == "memory":
                self.settle()
            self.say(f"{x} = {v.t}")
            return
        v, effect = self.value(at, mn, r, u)
        if v is None:
            return
        if effect:
            self.settle()
        if d:
            self.push(d, v)
        else:
            self.settle()
            self.say(v.t)

    def cond(self, op, a):
        op = op.removesuffix(".s")
        if op in ("ifnull", "ifnonnull"):
            return f"{a[0]} {'==' if op == 'ifnull' else '!='} null"
        m = re.fullmatch(r"if(?:_[ia]cmp)?(eq|ne|lt|ge|gt|le)", op)
        if m:
            return f"{a[0]} {CMP[m[1]]} {a[1] if len(a) > 1 else 0}"
        if op in ("brtrue", "brfalse"):
            return a[0].t if op == "brtrue" else f"!{a[0]}"
        m = re.fullmatch(r"b(eq|ne|lt|ge|gt|le)(\.un)?", op)
        if m:
            return f"{a[0]} {CMP[m[1]]} {a[1]}" + (" /* unsigned */" if m[2] and m[1] != "ne" else "")
        return f"{op}({', '.join(x.t for x in a)})"

    def value(self, at, mn, r, u):
        """(V, does it do something the rest could notice?)"""
        a = [x for x in tail(r) if not re.match(r'#\d+|"|0x0[0-9a-f]{7}$', x)]
        if u and u.kind == "call":
            a = self.args([x for x in a if re.fullmatch(r"s\d+", x)])
            c, m, full = parts(u.target)
            if u.how == "new":                                           # .NET
                return V(f"new {c}({', '.join(x.t for x in a)})", "memory"), True
            if m == "<init>" and a and a[0].new:
                n, t = a[0].new, V(f"new {c}({', '.join(x.t for x in a[1:])})", "memory")
                same = [k for k, v in self.pend.items() if v.new == n]
                self.settle()
                if len(same) == 1:
                    self.pend[same[0]] = t
                elif same:
                    t = self.temp(t)
                    for k in same:
                        self.pend[k] = t
                else:
                    self.say(t.t)
                return None, True
            return V(call(u, a, self.me), "memory"), True
        if u and u.kind in ("read", "write", "address"):
            c, f, _ = parts(u.target)
            a = self.args([x for x in a if re.fullmatch(r"s\d+", x)] or TOK.findall(r.split("/*")[0]))
            n = 2 if u.kind == "write" else 1
            where = f"{a[0]}.{f}" if len(a) == n else f"{c}.{f}"
            if u.kind == "write":
                return V(f"{where} = {a[-1].t}", "memory"), True
            return V(("&" if u.kind == "address" else "") + where, "memory", u.kind != "address"), False
        if u and u.kind == "string":
            return V(quote(u.target)), False
        if u and u.kind == "new":
            self.news += 1
            return V(f"new {short(u.target)} /* not set up yet */", new=self.news), False
        if u and u.kind == "lambda":
            c, m, _ = parts(u.target)
            if self.kind == "net":
                for x in TOK.findall(r):
                    self.pop(x)
                return V(f"&{c}.{m}"), False
            a = self.args([x for x in a if re.fullmatch(r"s\d+", x)])
            return V(f"{c}::{m}" + (f" /* keeps {', '.join(x.t for x in a)} */" if a else ""), worst(*a)), False
        op = mn.lower()
        num = re.fullmatch(r"(?:cil\.[\w.]+\()?(-?[\d.]+(?:e[+-]?\d+)?[fdL]?|null|this)\)?", r, re.I)
        if num:
            return V(num[1]), False
        g = re.sub(r"^(cil\.)", "", op).split("<")[0]
        cast = re.search(r"<(.*)>\(", r)
        names = re.findall(r'"([^"]*)"', r)
        a = self.args(a)
        b = re.fullmatch(r"([ilfd])?(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr)(\.un|\.ovf|\.ovf\.un)?", g)
        if b and len(a) == 2:
            o = BIN[b[2]] if b[3] != ".un" or b[2] != "shr" else ">>>"
            return V(f"{a[0]} {o} {a[1]}", "memory" if b[2] in ("div", "rem") and b[1] not in ("f", "d") and not re.fullmatch(r"-?[1-9]\d*L?", a[1].t) else worst(*a), False), False
        if g in ("ineg", "lneg", "fneg", "dneg", "neg", "not") and a:
            return V(("~" if g == "not" else "-") + str(a[0]), a[0].k, False), False
        if g in ("arraylength", "ldlen"):
            return V(f"{a[0]}.length", "memory" if a[0].k == "memory" else "local"), False
        if re.fullmatch(r"[abcdfils]aload|ldelem.*", g) and len(a) == 2:
            return V(f"{a[0]}[{a[1].t}]", "memory"), False
        if re.fullmatch(r"[abcdfils]astore|stelem.*", g) and len(a) == 3:
            return V(f"{a[0]}[{a[1].t}] = {a[2].t}", "memory"), True
        if re.fullmatch(r"[ilfd]2[ilfdbcs]", g):
            return V(f"({dict(i='int', l='long', f='float', d='double', b='byte', c='char', s='short')[g[2]]}) {a[0]}", a[0].k, False), False
        if g.startswith("conv."):
            return V(f"({g[5:]}) {a[0]}", a[0].k, False), False
        if g in ("checkcast", "castclass", "unbox.any"):
            n = short(cast[1] if cast else names[-1].strip("L;").replace("/", ".") if names else "?")
            return V(f"({n}) {a[0]}", "memory", False), False
        if g in ("instanceof", "isinst"):
            n = short(cast[1] if cast else names[-1].replace("/", ".") if names else "?")
            return V(f"{a[0]} instanceof {n}" if g == "instanceof" else f"{a[0]} as {n}", worst(*a), False), False
        if g == "box":
            return V(a[0].t, a[0].k, a[0].atom), False
        if g in ("anewarray", "newarr"):
            n = short(cast[1] if cast else names[-1].strip("L;").replace("/", ".") if names else "?")
            return V(f"new {n}[{a[0].t}]", "memory"), False
        if re.match(r"(ld(arg|loc)|[adfil]load)", g):
            v = a[-1] if a else self.args([r])[0]
            return (V("&" + v.t, "memory", False) if g.split(".")[0][-1] == "a" and g[:2] == "ld" else v), False
        if g in ("ceq", "cgt", "clt", "cgt.un", "clt.un") and len(a) == 2:
            return V(f"{a[0]} {dict(ceq='==', cgt='>', clt='<')[g[:3]]} {a[1]}", worst(*a), False), False
        if g == "ldtoken":
            return V(r), False
        if g in ("lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg"):
            return V(f"compare({a[0].t}, {a[1].t})", worst(*a)), False
        if not tail(r) and TOK.fullmatch(r):
            return self.pop(r), False
        if g.startswith("ld") and not a:
            return V(r.replace("cil.", "")), False
        return V(f"{re.sub(r'^cil[.]', '', r.split('(')[0]) if '(' in r else r}({', '.join(x.t for x in a)})" if "(" in r else r, "memory"), True


def fold(kind, method, lines, uses):
    """[(offset or None, text)] for Java and .NET"""
    f = Folder(kind, method, uses)
    off = lambda x: x.get("offset", x.get("il_offset"))                  # noqa: E731
    pre = "IL_" if kind == "net" else "L"
    name = lambda n: f"IL_{n:04x}" if kind == "net" else f"L{n}"         # noqa: E731
    text = [re.sub(r"^IL_[0-9a-f]+: ", "", x["text"]) for x in lines]
    marks = {name(h[2]) for h in method.traps}
    for i, (x, t) in enumerate(zip(lines, text)):
        nxt = name(off(lines[i + 1])) if i + 1 < len(lines) else ""
        marks |= {m for m in re.findall(rf"\b(?:goto|leave|default:|\d+:|->) ({pre}[0-9a-fA-F]+)", t) if m != nxt or not re.search(rf"else goto {m}$", t) or t.count(m) > 1}
        if "switch" in x["mnemonic"]:
            marks |= set(re.findall(rf"\b{pre}[0-9a-fA-F]+\b", t))
    out = []
    for i, (x, t) in enumerate(zip(lines, text)):
        a, n = off(x), len(f.out)
        nxt = name(off(lines[i + 1])) if i + 1 < len(lines) else ""
        if name(a) in marks:
            f.flush()
            f.say(f"{name(a)}:")
            if a in {h[2] for h in method.traps}:
                f.pend["s0"] = V("the_exception")
        f.line(a, x["mnemonic"], t)
        m = re.search(r" else goto (\w+)$", t)
        if m and m[1] != nxt:
            f.say(f"goto {m[1]}")
            marks.add(m[1])
        if f.out and f.out[-1] == f"goto {nxt}" and len(f.out) > n:
            f.out.pop()
        out += [(a, y) for y in f.out[n:]]
    n = len(f.out)
    f.flush()
    return out + [(None, y) for y in f.out[n:]]


def dalvik(method, lines, uses):
    """[(offset, text)] for Android: registers instead of a stack, so lines stay lines"""
    by, me = {u.at: u for u in uses}, method.name.split("::")[0]
    out, marks, held, new = [], {f"L{h[2]}" for h in method.traps}, None, {}
    for i, x in enumerate(lines):
        nxt = f"L{lines[i + 1]['unit_offset']}" if i + 1 < len(lines) else ""
        for m in re.findall(r"goto (L\d+)", x["text"]):
            if m != nxt or not re.search(rf"else goto {m};$", x["text"]) or x["text"].count(m + ";") > 1:
                marks.add(m)

    def emit(at, t):
        out.append((at, t))
    for i, x in enumerate(lines):
        at, mn, t = x["unit_offset"], x["mnemonic"], x["text"].rstrip(";").strip()
        nxt = f"L{lines[i + 1]['unit_offset']}" if i + 1 < len(lines) else ""
        if held and not mn.startswith("move-result"):
            emit(*held)
            held = None
        if f"L{at}" in marks:
            for r, (a, c) in new.items():
                emit(a, f"{r} = new {c} /* not set up yet */")
            new = {}
            emit(at, f"L{at}:")
        u = by.get(at)
        regs = re.findall(r"\bv\d+\b", t)
        for r in [r for r in new if r in regs and not (u and u.kind == "call" and "<init>" in u.target)]:
            a, c = new.pop(r)
            emit(a, f"{r} = new {c} /* not set up yet */")
        if mn.endswith("-payload") or mn == "nop":
            continue
        if u and u.kind == "call":
            a = [V(r) for r in re.findall(r"\bv\d+\b", t[t.rindex(" ("):])] if " (" in t else []
            wide = re.findall(r"wide\(v(\d+)", t)
            a = [v for j, v in enumerate(a) if not (j and a[j - 1].t[1:] in wide and int(v.t[1:]) == int(a[j - 1].t[1:]) + 1)]
            if "::<init>" in u.target and a and a[0].t in new:
                emit(at, f"{a[0].t} = new {new.pop(a[0].t)[1]}({', '.join(v.t for v in a[1:])})")
            else:
                for r in [r for r in new if any(v.t == r for v in a)]:
                    q, c = new.pop(r)
                    emit(q, f"{r} = new {c} /* not set up yet */")
                held = (at, call(u, a, me) if not (u.how == "special" and "::<init>" in u.target and u.target.split("::")[0] != me) else f"{a[0].t}.super({', '.join(v.t for v in a[1:])})")
            continue
        if mn.startswith("move-result"):
            r = regs[0] if regs else "?"
            emit(held[0] if held else at, f"{r} = {held[1] if held else 'result'}")
            held = None
            continue
        if u and u.kind == "new":
            new[regs[0]] = (at, short(u.target))
            continue
        if u and u.kind == "string":
            t = f"{regs[0]} = {quote(u.target)}"
        elif u and u.kind in ("read", "write"):
            c, f, _ = parts(u.target)
            st = mn[0] == "s"
            if u.kind == "read":
                t = f"{regs[0]} = {c if st else regs[1]}.{f}"
            else:
                t = f"{c if st else regs[0]}.{f} = {regs[-1]}"
        else:
            m = re.match(r"(v\d+) = (\w+)\((.*)\)$", t)
            e = re.fullmatch(r"([a-z]+)_(?:int|long|float|double)(?:_\w+)?", m[2]) if m else None
            a = split(m[3]) if m else []
            ty = re.search(r'type@\d+\("([^"]*)"\)', t)
            ty = short(re.sub(r"^\[*L|;$", "", ty[1]).replace("/", ".")) + "[]" * ty[1].count("[") if ty else "?"
            if m and m[2].startswith("const") and len(a) == 1 and re.fullmatch(r"-?\d+", a[0]):
                t = f"{m[1]} = {a[0]}"
            elif e and e[1] in BIN and len(a) == 2:
                t = f"{m[1]} = {a[0]} {BIN[e[1]]} {a[1]}"
            elif e and e[1] == "rsub" and len(a) == 2:
                t = f"{m[1]} = {a[1]} - {a[0]}"
            elif m and m[2].startswith("move"):
                t = f"{m[1]} = {a[0]}"
            elif m and m[2] == "array_length":
                t = f"{m[1]} = {a[0]}.length"
            elif m and m[2].startswith("aget"):
                t = f"{m[1]} = {a[0]}[{a[1]}]"
            elif m and m[2] == "new_array":
                t = f"{m[1]} = new {ty.replace('[]', '', 1)}[{a[-1]}]"
            elif m and m[2] == "const_class":
                t = f"{m[1]} = {ty}.class"
            elif m and m[2] == "instance_of":
                t = f"{m[1]} = {a[0]} instanceof {ty}"
            elif mn == "check-cast":
                t = f"{regs[0]} = ({ty}) {regs[0]}"
            elif mn.startswith("aput") and len(regs) == 3:
                t = f"{regs[0]}[{regs[1]}] = {regs[2]}"
            elif mn == "return-object" or mn == "return-wide":
                t = f"return {regs[0]}"
            elif mn.startswith("if-"):
                m = re.match(r"(if .*? goto L\d+); else goto (L\d+)$", t)
                if m:
                    emit(at, m[1])
                    if m[2] != nxt:
                        emit(at, f"goto {m[2]}")
                    continue
            elif t == f"goto {nxt}":
                continue
        emit(at, t)
    if held:
        emit(*held)
    for r, (a, c) in new.items():
        emit(a, f"{r} = new {c} /* not set up yet */")
    return out


def check(out, uses, lines):
    """[what the readable form lost]: every reachable call, write and string must still be there"""
    alive = {x.get("offset", x.get("il_offset", x.get("unit_offset"))) for x in lines if x.get("reachable", True) and "unavailable" not in x["text"] and "opaque" not in x["text"]}
    text, lost = "\n".join(t for _, t in out), []
    want = {}
    for u in uses:
        if u.at not in alive or u.kind not in ("call", "write", "string"):
            continue
        c, m, _ = parts(u.target)
        if u.kind == "string":
            k = quote(u.target)
        elif u.kind == "write":
            k = f".{m} = "
        elif m in ("<init>", ".ctor"):
            continue
        else:
            k = f".{m}("
        want[k] = want.get(k, 0) + 1
    for k, n in want.items():
        if text.count(k) < n:
            lost.append(f"{k} {text.count(k)} of {n}")
    return lost
