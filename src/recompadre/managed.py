"""Our own reader for Android, Java and .NET code: methods by name, and every call, field use and string in them.

zword writes the readable form; this file decodes the same bytecode separately, so the two can be compared."""
import re
import struct
import zipfile
from collections import namedtuple

from .jsfiles import unzip
from .util import Fail, clean

Method = namedtuple("Method", "id name code static traps", defaults=(False, ()))    # id: what `dec` accepts; code: (which file inside, class index, method index)
Use = namedtuple("Use", "method at kind target how", defaults=("",))   # method: position in Code.methods; kind: call, read, write, address, string, new, lambda
# traps: (first covered offset, first not covered, handler offset, exception type or None for any)


class Code:
    """methods, uses, and where to find things"""

    def __init__(self):
        self.methods, self.uses, self.parent, self.parts, self.bad = [], [], {}, {}, 0

    def finish(self):
        self.by_name = {m.name: i for i, m in enumerate(self.methods)}
        self.by_id = {m.id: i for i, m in enumerate(self.methods)}
        out, self.written = [], {}                               # written: the class named in the code, where it differs
        for u in self.uses:                                      # a call may name a child class that only inherits the method
            t = u.target
            if u.kind in ("call", "lambda") and t not in self.by_name and "::" in t:
                c, _, rest = t.partition("::")
                seen = set()
                while c in self.parent and c not in seen:
                    seen.add(c)
                    c = self.parent[c]
                    if f"{c}::{rest}" in self.by_name:
                        t = f"{c}::{rest}"
                        break
            if t != u.target:
                self.written[u.method, u.at] = u.target
                u = u._replace(target=t)
            out.append(u)
        self.uses = out
        self.of, self.to = {}, {}
        for u in out:
            self.of.setdefault(u.method, []).append(u)
            self.to.setdefault(u.target, []).append(u)
        return self


# --------------------------------------------------------------------------- Android
_LEN = [1] * 256
for _r, _n in (((0x02, 0x02), 2), ((3, 3), 3), ((5, 5), 2), ((6, 6), 3), ((8, 8), 2), ((9, 9), 3), ((0x13, 0x13), 2), ((0x14, 0x14), 3), ((0x15, 0x16), 2), ((0x17, 0x17), 3),
               ((0x18, 0x18), 5), ((0x19, 0x1A), 2), ((0x1B, 0x1B), 3), ((0x1C, 0x1C), 2), ((0x1F, 0x20), 2), ((0x22, 0x23), 2), ((0x24, 0x26), 3), ((0x29, 0x29), 2),
               ((0x2A, 0x2C), 3), ((0x2D, 0x3D), 2), ((0x44, 0x6D), 2), ((0x6E, 0x72), 3), ((0x74, 0x78), 3), ((0x90, 0xAF), 2), ((0xD0, 0xE2), 2), ((0xFA, 0xFB), 4),
               ((0xFC, 0xFD), 3), ((0xFE, 0xFF), 2)):
    for _i in range(_r[0], _r[1] + 1):
        _LEN[_i] = _n


def _leb(d, p):
    v = s = 0
    while True:
        b = d[p]
        p += 1
        v |= (b & 0x7F) << s
        if b < 0x80:
            return v, p
        s += 7


def java_name(t):
    """Lcom/a/B; -> com.a.B    [I -> int[]"""
    n = len(t) - len(t.lstrip("["))
    t = t[n:]
    t = t[1:-1].replace("/", ".") if t[:1] == "L" and t[-1:] == ";" else {"I": "int", "V": "void", "Z": "boolean", "B": "byte", "C": "char", "S": "short", "J": "long", "F": "float", "D": "double"}.get(t, t)
    return clean(t) + "[]" * n


def mutf8(b):
    """the way Android and Java files store text"""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass" if b"\xed" in b else "replace").encode("utf-16", "surrogatepass").decode("utf-16", "replace")


_HOW = {0x6F: "super", 0x70: "special", 0x71: "static"}


def _dex_traps(d, p, count, types):
    out, lists = [], p + 8 * count
    for j in range(count):
        a, n, h = struct.unpack_from("<IHH", d, p + 8 * j)
        q = lists + h
        k, q0 = _leb(d, q)
        k, q = k - (1 << 7 * (q0 - q)) if d[q0 - 1] & 0x40 else k, q0
        for _ in range(abs(k)):
            t, q = _leb(d, q)
            to, q = _leb(d, q)
            out.append((a, a + n, to, types[t]))
        if k <= 0:
            out.append((a, a + n, _leb(d, q)[0], None))
    return tuple(out)


def dex(d, part, c):
    """add one classes.dex"""
    if d[:4] != b"dex\n":
        raise Fail(f"{part} is not Android bytecode")
    u32 = lambda o: struct.unpack_from("<I", d, o)[0]                   # noqa: E731
    u16 = lambda o: struct.unpack_from("<H", d, o)[0]                   # noqa: E731
    ns, so, nt, to, np, po, nf, fo, nm, mo, nc, co = struct.unpack_from("<12I", d, 0x38)
    strs = []
    for i in range(ns):
        _, p = _leb(d, u32(so + 4 * i))
        strs.append(mutf8(d[p:d.index(b"\0", p)]))
    types = [java_name(strs[u32(to + 4 * i)]) for i in range(nt)]
    protos = []
    for i in range(np):
        _, ret, q = struct.unpack_from("<III", d, po + 12 * i)
        protos.append("(" + ", ".join(types[u16(q + 4 + 2 * j)] for j in range(u32(q))) + ")" if q else "()")
    fields = [f"{types[a]}::{clean(strs[n])}" for a, _, n in (struct.unpack_from("<HHI", d, fo + 8 * i) for i in range(nf))]
    meths = [f"{types[a]}::{clean(strs[n])}{protos[p]}" for a, p, n in (struct.unpack_from("<HHI", d, mo + 8 * i) for i in range(nm))]
    for k in range(nc):
        cls, _, sup, _, _, _, data, _ = struct.unpack_from("<8I", d, co + 32 * k)
        if sup != 0xFFFFFFFF:
            c.parent[types[cls]] = types[sup]
        if not data:
            continue
        p, cnt = data, []
        for _ in range(4):
            v, p = _leb(d, p)
            cnt.append(v)
        for _ in range(cnt[0] + cnt[1]):
            _, p = _leb(d, p)
            _, p = _leb(d, p)
        for group in cnt[2:]:
            m = 0
            for _ in range(group):
                v, p = _leb(d, p)
                m += v
                acc, p = _leb(d, p)
                off, p = _leb(d, p)
                i = len(c.methods)
                c.methods.append(Method(f"{part.rsplit('/')[-1].removesuffix('.dex').removeprefix('classes') or 1}:{m}", meths[m], (part, k, m) if off else None, bool(acc & 8)))
                if not off:
                    continue
                n = u32(off + 12)
                if u16(off + 6):
                    c.methods[i] = c.methods[i]._replace(traps=_dex_traps(d, off + 16 + 2 * (n + n % 2), u16(off + 6), types))
                code, x = struct.unpack_from(f"<{n}H", d, off + 16), 0
                while x < n:
                    w = code[x]
                    op = w & 0xFF
                    if w in (0x100, 0x200, 0x300) and x + 1 < n:        # a data table inside the code
                        x += code[x + 1] * 2 + 4 if w == 0x100 else code[x + 1] * 4 + 2 if w == 0x200 else (code[x + 1] * (code[x + 2] | code[x + 3] << 16) + 1) // 2 + 4
                        continue
                    if x + _LEN[op] > n:
                        c.bad += 1
                        break
                    if 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78 or op in (0xFA, 0xFB):
                        c.uses.append(Use(i, x, "call", meths[code[x + 1]], _HOW.get(op - 6 if op >= 0x74 else op, "virtual")))
                    elif 0x52 <= op <= 0x6D:
                        c.uses.append(Use(i, x, "read" if (op - 0x52) // 7 % 2 == 0 else "write", fields[code[x + 1]]))
                    elif op in (0x1A, 0x1B):
                        c.uses.append(Use(i, x, "string", strs[code[x + 1] | (code[x + 2] << 16 if op == 0x1B else 0)]))
                    elif op == 0x22:
                        c.uses.append(Use(i, x, "new", types[code[x + 1]]))
                    x += _LEN[op]


# --------------------------------------------------------------------------- Java
_JV = {0x10: 1, 0x11: 2, 0x12: 1, 0x13: 2, 0x14: 2, 0x84: 2, 0xB9: 4, 0xBA: 4, 0xBC: 1, 0xC5: 3, 0xC8: 4, 0xC9: 4, 0xA9: 1, 0xC0: 2, 0xC1: 2, 0xBB: 2, 0xBD: 2, 0xC6: 2, 0xC7: 2}
_JV.update({x: 1 for x in (*range(0x15, 0x1A), *range(0x36, 0x3B))})
_JV.update({x: 2 for x in (*range(0x99, 0xA9), *range(0xB2, 0xB9))})


def _desc(t):
    """(ILjava/lang/String;)V -> (int, java.lang.String)"""
    return "(" + ", ".join(java_name(x) for x in re.findall(r"\[*(?:L[^;]*;|[A-Z])", t[1:t.rindex(")")])) + ")"


def java(d, part, entry, c):
    """add one .class file"""
    u16 = lambda o: (d[o] << 8) | d[o + 1]                               # noqa: E731
    u32 = lambda o: struct.unpack_from(">I", d, o)[0]                    # noqa: E731
    n, p, pool, i = u16(8), 10, {}, 1
    while i < n:
        t = d[p]
        if t == 1:
            pool[i] = d[p + 3:p + 3 + u16(p + 1)]
            p += 3 + u16(p + 1)
        else:
            z = {3: 5, 4: 5, 5: 9, 6: 9, 7: 3, 8: 3, 9: 5, 10: 5, 11: 5, 12: 5, 15: 4, 16: 3, 17: 5, 18: 5, 19: 3, 20: 3}[t]
            pool[i] = (t, u16(p + 1), u16(p + 3) if z == 5 else u16(p + 2) if t == 15 else 0)
            p += z
            i += t in (5, 6)
        i += 1
    text = lambda k: clean(mutf8(pool[k]))                               # noqa: E731

    def cls(k):
        t = text(pool[k][1])
        return java_name(t if t[:1] == "[" else f"L{t};")

    def member(k, call):
        _, a, b = pool[k]
        _, nm, ds = pool[b]
        return f"{cls(a)}::{text(nm)}" + (_desc(text(ds)) if call else "")
    me = cls(u16(p + 2))
    if u16(p + 4):
        c.parent[me] = cls(u16(p + 4))
    p += 8 + 2 * u16(p + 6)
    lambdas = []
    for part_no in range(2):                                             # fields, then methods
        k = u16(p)
        p += 2
        for j in range(k):
            nm, ds, at = u16(p + 2), u16(p + 4), u16(p + 6)
            p += 8
            body, acc = None, u16(p - 8)
            for _ in range(at):
                if text(u16(p)) == "Code" and part_no:
                    body = p + 14, u32(p + 10)
                p += 6 + u32(p + 2)
            if not part_no:
                continue
            i = len(c.methods)
            c.methods.append(Method(f"{entry}:{j}" if entry is not None else str(j), f"{me}::{text(nm)}{_desc(text(ds))}", (part, None, j) if body else None, bool(acc & 8)))
            if not body:
                continue
            q, e = body[0], sum(body)
            c.methods[i] = c.methods[i]._replace(traps=tuple((u16(x), u16(x + 2), u16(x + 4), cls(u16(x + 6)) if u16(x + 6) else None) for x in range(e + 2, e + 2 + 8 * u16(e), 8)))
            st = q
            while q < e:
                op = d[q]
                if 0xB6 <= op <= 0xB9:
                    c.uses.append(Use(i, q - st, "call", member(u16(q + 1), True), {0xB7: "special", 0xB8: "static"}.get(op, "virtual")))
                elif op == 0xBA:
                    lambdas.append((i, q - st, pool[u16(q + 1)][1]))
                elif 0xB2 <= op <= 0xB5:
                    c.uses.append(Use(i, q - st, "write" if op & 1 else "read", member(u16(q + 1), False)))
                elif op in (0x12, 0x13):
                    x = pool.get(d[q + 1] if op == 0x12 else u16(q + 1))
                    if x and x[0] == 8:
                        c.uses.append(Use(i, q - st, "string", mutf8(pool[x[1]])))
                elif op == 0xBB:
                    c.uses.append(Use(i, q - st, "new", cls(u16(q + 1))))
                if op in (0xAA, 0xAB):                                   # a switch
                    x = q + 4 - (q - st) % 4
                    q = x + (12 + 4 * ((u32(x + 8) - u32(x + 4) & 0xFFFFFFFF) + 1) if op == 0xAA else 8 + 8 * u32(x + 4))
                elif op == 0xC4:
                    q += 6 if d[q + 1] == 0x84 else 4
                else:
                    q += 1 + _JV.get(op, 0)
    if not lambdas:
        return
    n = u16(p)
    p += 2
    for _ in range(n):                                                   # the code behind each lambda or method reference
        if text(u16(p)) == "BootstrapMethods":
            q, boot = p + 8, []
            for _ in range(u16(p + 6)):
                k = u16(q + 2)
                boot.append([u16(q + 4 + 2 * x) for x in range(k)])
                q += 4 + 2 * k
            for i, at, b in lambdas:
                for x in boot[b]:
                    if type(pool.get(x)) is tuple and pool[x][0] == 15 and pool[pool[x][2]][0] in (10, 11):
                        c.uses.append(Use(i, at, "lambda", member(pool[x][2], True)))
        p += 6 + u32(p + 2)


# --------------------------------------------------------------------------- .NET
_S, _G, _B = "S", "G", "B"
_CODED = {"TDR": (2, (2, 1, 27)), "HC": (2, (4, 8, 23)), "HA": (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)), "HF": (1, (4, 8)), "HD": (2, (2, 6, 32)),
          "MRP": (3, (2, 1, 26, 6, 27)), "HS": (1, (20, 23)), "MDR": (1, (6, 10)), "MF": (1, (4, 6)), "IM": (2, (38, 35, 39)), "CT": (3, (6, 10)), "RS": (2, (0, 26, 35, 1)), "TM": (1, (2, 6))}
_TABLES = {0: "2SGGG", 1: ("RS", "S", "S"), 2: "4SS,TDR,4t,6t", 3: "4t", 4: "2SB", 5: "6t", 6: "422SB,8t", 7: "8t", 8: "22S", 9: "2t,TDR", 10: "MRP,SB", 11: "2,HC,B", 12: "HA,CT,B", 13: "HF,B",
           14: "2,HD,B", 15: "24,2t", 16: "4,4t", 17: "B", 18: "2t,20t", 19: "20t", 20: "2S,TDR", 21: "2t,23t", 22: "23t", 23: "2SB", 24: "2,6t,HS", 25: "2t,MDR,MDR", 26: "S", 27: "B",
           28: "2,MF,S,26t", 29: "4,4t", 30: "44", 31: "4", 32: "422224BSS", 33: "4", 34: "444", 35: "22224BSSB", 36: "4,35t", 37: "444,35t", 38: "4SB", 39: "44SS,IM", 40: "44S,IM",
           41: "2t,2t", 42: "22,TM,S", 43: "MDR,B"}
_IL = {0x20: 4, 0x21: 8, 0x22: 4, 0x23: 8, 0x27: 4, 0x28: 4, 0x29: 4, 0x1F: 1, 0xDE: 1, 0xDD: 4, 0xC2: 4, 0xC6: 4, 0xD0: 4, 0x6F: 4, 0x79: 4, 0x8C: 4, 0x8D: 4, 0x8F: 4, 0xA3: 4, 0xA4: 4, 0xA5: 4}
_IL.update({x: 1 for x in (*range(0x0E, 0x14), *range(0x2B, 0x38))})
_IL.update({x: 4 for x in (*range(0x38, 0x45), *range(0x70, 0x76), *range(0x7B, 0x82))})
_FE = {0x06: 4, 0x07: 4, **{x: 2 for x in range(0x09, 0x0F)}, 0x12: 1, 0x15: 4, 0x16: 4, 0x19: 1, 0x1C: 4}


class Net:
    """the tables inside a .NET program"""

    def __init__(self, d):
        self.d = d
        e = struct.unpack_from("<I", d, 0x3C)[0]
        o = e + 24
        so = o + struct.unpack_from("<H", d, e + 20)[0]
        self.secs = [struct.unpack_from("<IIII", d, so + 40 * i + 8) for i in range(struct.unpack_from("<H", d, e + 6)[0])]
        plus = struct.unpack_from("<H", d, o)[0] == 0x20B
        cli = self.off(struct.unpack_from("<I", d, o + (112 if plus else 96) + 112)[0])
        md = self.off(struct.unpack_from("<I", d, cli + 8)[0])
        p = md + 16 + struct.unpack_from("<I", d, md + 12)[0]
        self.st, k = {}, struct.unpack_from("<H", d, p + 2)[0]
        p += 4
        for _ in range(k):
            q = d.index(b"\0", p + 8)
            self.st[d[p + 8:q].decode()] = md + struct.unpack_from("<I", d, p)[0]
            p += 8 + ((q - p - 8) // 4 + 1) * 4
        t = self.st.get("#~", self.st.get("#-"))
        heaps, valid = d[t + 6], struct.unpack_from("<Q", d, t + 8)[0]
        n, p = {}, t + 24
        for i in range(64):
            if valid >> i & 1:
                n[i] = struct.unpack_from("<I", d, p)[0]
                p += 4
        self.n = n
        size = {"S": 4 if heaps & 1 else 2, "G": 4 if heaps & 2 else 2, "B": 4 if heaps & 4 else 2, "2": 2, "4": 4}
        self.cols, self.at = {}, {}
        for i in range(44):
            c = []
            for x in _TABLES[i] if isinstance(_TABLES[i], tuple) else _TABLES[i].split(","):
                if x in _CODED:
                    b, ts = _CODED[x]
                    c.append(4 if max(n.get(z, 0) for z in ts) >= 1 << (16 - b) else 2)
                elif x[-1] == "t":
                    c.append(4 if n.get(int(x[:-1]), 0) >= 1 << 16 else 2)
                else:
                    c += [size[z] for z in x]
            self.cols[i], self.at[i] = c, p
            p += n.get(i, 0) * sum(c)
        self.memo = {}
        self.outer = {a: b for a, b in (self.row(41, i) for i in range(1, n.get(41, 0) + 1))}

    def off(self, r):
        return next(r - va + ro for vs, va, rs, ro in self.secs if va <= r < va + max(vs, rs))

    def row(self, t, i):
        if not 1 <= i <= self.n.get(t, 0):
            raise IndexError
        p, out = self.at[t] + (i - 1) * sum(self.cols[t]), []
        for z in self.cols[t]:
            out.append(struct.unpack_from("<H" if z == 2 else "<I", self.d, p)[0])
            p += z
        return out

    def text(self, i):
        a = self.st["#Strings"] + i
        return clean(self.d[a:self.d.index(b"\0", a)].decode("utf-8", "replace"))

    def blob(self, p):
        """(start, length) of a length-prefixed block; also decodes a compressed number"""
        b = self.d[p]
        if b < 0x80:
            return p + 1, b
        if b < 0xC0:
            return p + 2, (b & 0x3F) << 8 | self.d[p + 1]
        return p + 4, int.from_bytes(self.d[p:p + 4], "big") & 0x1FFFFFFF

    def user_text(self, i):
        p, n = self.blob(self.st["#US"] + i)
        return self.d[p:p + (n & ~1)].decode("utf-16-le", "replace")

    def type(self, t, i, deep=0):
        k = t, i
        if k not in self.memo:
            r = "?"
            if deep < 20:
                if t == 2:
                    _, nm, ns, *_ = self.row(2, i)
                    r = f"{self.type(2, self.outer[i], deep + 1)}/{self.text(nm)}" if i in self.outer else ".".join(filter(None, (self.text(ns), self.text(nm))))
                elif t == 1:
                    sc, nm, ns = self.row(1, i)
                    r = f"{self.type(1, sc >> 2, deep + 1)}/{self.text(nm)}" if sc & 3 == 3 and sc >> 2 else ".".join(filter(None, (self.text(ns), self.text(nm))))
                elif t == 27:
                    p, _ = self.blob(self.st["#Blob"] + self.row(27, i)[0])
                    if self.d[p] == 0x15:
                        p += 1
                    if self.d[p] in (0x11, 0x12):
                        _, v = self.blob(p + 1)
                        r = self.type((2, 1, 27)[v & 3], v >> 2, deep + 1)
                elif t == 26:
                    r = self.text(self.row(26, i)[0])
            self.memo[k] = r
        return self.memo[k]

    def token(self, x, deep=0):
        t, i = x >> 24, x & 0xFFFFFF
        k = "m", x
        if k not in self.memo:
            if t == 6:
                r = f"{self.type(2, self.owner(i, 5))}::{self.text(self.row(6, i)[3])}"
            elif t == 4:
                r = f"{self.type(2, self.owner(i, 4))}::{self.text(self.row(4, i)[1])}"
            elif t == 10:
                c, nm, _ = self.row(10, i)
                pt = (2, 1, 26, 6, 27)[c & 7]
                r = (self.token(0x06000000 | c >> 3).split("::")[0] if pt == 6 else self.type(pt, c >> 3)) + "::" + self.text(nm)
            elif t == 43 and not deep:
                c = self.row(43, i)[0]
                r = self.token((0x0A000000 if c & 1 else 0x06000000) | c >> 1, 1)
            else:
                r = self.type(t, i) if t in (1, 2, 27) else f"token {x:08x}"
            self.memo[k] = r
        return self.memo[k]

    def instance(self, x):
        """does this method take a `this`?"""
        t, i = x >> 24, x & 0xFFFFFF
        if t == 43:
            q = self.row(43, i)[0]
            t, i = 10 if q & 1 else 6, q >> 1
        p, _ = self.blob(self.st["#Blob"] + self.row(t, i)[4 if t == 6 else 2])
        return bool(self.d[p] & 0x20)

    def owner(self, i, col):
        """the class that a field (col 4) or method (col 5) belongs to"""
        import bisect
        k = "own", col
        if k not in self.memo:
            self.memo[k] = [self.row(2, j)[col] for j in range(1, self.n.get(2, 0) + 1)]
        return bisect.bisect_right(self.memo[k], i)


def net(d, part, c):
    """add a .NET program"""
    m = Net(d)
    names = {}
    for i in range(1, m.n.get(6, 0) + 1):
        names.setdefault(m.token(0x06000000 | i), []).append(i)
    label = {}
    for nm, ids in names.items():                                        # overloads share a name, so say which one
        for i in ids:
            label[i] = nm if len(ids) == 1 else f"{nm}#{ids.index(i) + 1}"

    def name(x):
        if x >> 24 == 43 and 1 <= (x & 0xFFFFFF) <= m.n.get(43, 0):
            q = m.row(43, x & 0xFFFFFF)[0]
            x = (0x0A000000 if q & 1 else 0x06000000) | q >> 1
        if x >> 24 == 6:
            return label[x & 0xFFFFFF]
        n = m.token(x)
        return label[names[n][0]] if len(names.get(n, ())) == 1 else n
    for i in range(1, m.n.get(2, 0) + 1):
        e = m.row(2, i)[3]
        if e >> 2:
            c.parent[m.type(2, i)] = m.type((2, 1, 27)[e & 3], e >> 2)
    for i in range(1, m.n.get(6, 0) + 1):
        rva, impl, *_ = m.row(6, i)
        k = len(c.methods)
        c.methods.append(Method(f"{0x06000000 | i:08x}", label[i], (part, None, 0x06000000 | i) if rva and not impl & 3 else None, bool(m.row(6, i)[2] & 0x10)))
        if not rva or impl & 3:
            continue
        p = m.off(rva)
        n, p = (d[p] >> 2, p + 1) if d[p] & 3 == 2 else (struct.unpack_from("<I", d, p + 4)[0], p + 12)
        st, e = p, p + n
        while p < e:
            op, z = d[p], 1
            if op == 0xFE:
                op, z = 0x100 | d[p + 1], 2
            g = _FE.get(op & 0xFF, 0) if op > 0xFF else _IL.get(op, 0)
            if op == 0x45:
                g = 4 + 4 * struct.unpack_from("<I", d, p + 1)[0]
            if g == 4 and op in (0x28, 0x6F, 0x73, 0x72, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x106, 0x107):
                x = struct.unpack_from("<I", d, p + z)[0]
                try:
                    if op == 0x72:
                        c.uses.append(Use(k, p - st, "string", m.user_text(x & 0xFFFFFF)))
                    else:
                        c.uses.append(Use(k, p - st, "call" if op in (0x28, 0x6F, 0x73) else "write" if op in (0x7D, 0x80) else "read" if op in (0x7B, 0x7E) else "lambda" if op > 0xFF else "address", name(x),
                                          "new" if op == 0x73 else "static" if op in (0x7E, 0x7F, 0x80) or op in (0x28, 0x6F) and not m.instance(x) else "virtual"))
                except (IndexError, KeyError, ValueError):
                    c.bad += 1
            p += z + g


# ---------------------------------------------------------------------------
def load(path, kind):
    """read a whole program. Parts that cannot be read are counted in .bad, never skipped silently"""
    c = Code()
    hurt = (struct.error, IndexError, KeyError, ValueError, StopIteration, TypeError, AttributeError)
    with open(path, "rb") as f:
        head = f.read(4)
        d = b"" if head == b"PK\3\4" else head + f.read()
    if not d:
        with zipfile.ZipFile(path) as z:
            for i, n in enumerate(z.namelist()):
                if (re.fullmatch(r"classes\d*\.dex", n) if kind == "dex" else n.endswith(".class")):
                    try:
                        b = unzip(z, n)
                        dex(b, n, c) if kind == "dex" else java(b, n, i, c)
                    except hurt + (zipfile.BadZipFile, NotImplementedError, RuntimeError):
                        c.bad += 1
    else:
        try:
            dex(d, "classes.dex", c) if kind == "dex" else java(d, "", None, c) if kind == "java" else net(d, "", c)
        except hurt as e:
            raise Fail(f"this file is damaged or protected: {type(e).__name__}")
    if not c.methods:
        raise Fail("no readable code was found in this file" + (f" ({c.bad} parts could not be read)" if c.bad else ""))
    return c.finish()
