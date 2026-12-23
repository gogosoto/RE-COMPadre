"""Turns AVX/SSE instructions that zword cannot model into readable C-like lines.

It keeps track of vector registers whose exact contents are known (loaded from read-only memory, or zeroed), so a store can be
shown with its real values. The order of operands follows Intel's manual. Anything without a rule of its own is shown as a
call named after the instruction, which is always exact.
"""
import re
import struct

REG = re.compile(r"^([xyz])mm(\d+)$")
BYTES = {"x": 16, "y": 32, "z": 64}
ELEM = {"ps": ("float", 4), "pd": ("double", 8), "ss": ("float", 4), "sd": ("double", 8), "b": ("byte", 1), "w": ("word", 2), "d": ("dword", 4), "q": ("qword", 8)}
ARITH = {"add": "+", "sub": "-", "mul": "*", "div": "/", "and": "&", "or": "|", "xor": "^"}
PRED = {"eq": "==", "lt": "<", "le": "<=", "neq": "!=", "nlt": "!(<)", "nle": "!(<=)", "nge": "!(>=)", "ngt": "!(>)", "ge": ">=", "gt": ">", "neq_uq": "!=", "eq_oq": "=="}
MOVE = re.compile(r"^v?(mov[aul]p[sd]|mov[au]ps|movdq[au](8|16|32|64)?|lddqu|movntps|movntpd|movntdq|movntdqa)$")
SCALAR = re.compile(r"^v?mov(s[sd]|d|q)$")


def split(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        depth += (ch == "[") - (ch == "]")
        if ch == "," and not depth:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return out + [cur.strip()] if cur.strip() else out


def show(b):
    """known bytes as numbers a person can read"""
    if not any(b):
        return "0"
    n = len(b)
    if n in (4, 8):
        f = struct.unpack("<f" if n == 4 else "<d", b)[0]
        i = int.from_bytes(b, "little")
        return f"{f:.7g}" if 1e-6 < abs(f) < 1e9 else f"{i:#x}"
    d = struct.unpack(f"<{n // 4}I", b)
    f = struct.unpack(f"<{n // 4}f", b)
    if all(x == 0 or 1e-6 < abs(y) < 1e9 for x, y in zip(d, f)):
        v = [f"{y:.7g}" for y in f]
    else:
        v = [f"{x:#x}" if x > 9 else str(x) for x in d]
    return "{" + ", ".join(v) + "}" if len(set(v)) > 1 else f"{{{v[0]} x{len(v)}}}"


class Vectors:
    """call line() for every instruction of a function part, in address order"""

    def __init__(self, session, targets):
        self.s, self.targets = session, targets
        self.saved = session.img.vector_saved
        self.k = {}                            # register number -> known bytes (low part)
        self.dirty, self.saves, self.flags = set(), {}, {}      # flags: {address: what a branch after it means}

    def _reset(self):
        self.k = {}

    def mem(self, op, a, size, ops):
        """(text, rva or None, width) of a memory operand"""
        from .index import RIP, SIZE, WIDTH, WNAME
        at = op.index("[")
        m = SIZE.search(op[:at])
        w = WIDTH[WNAME.get(m[1], 0)] if m else 0
        m = RIP.search(op)
        if m:
            t = a + size + (int(m[2], 0) if m[1] == "+" else -int(m[2], 0))
            return self.s.nm(t) or f"mem_{t:X}", t, w
        from .index import CODE_KINDS, TABLE, VIA
        t = next((x[1] for x in self.s.ix.out(a, a + 1) if x[4] & VIA and not x[4] & TABLE and x[2] not in CODE_KINDS), None)
        if t is not None:                       # the address was followed through a register
            return self.s.nm(t) or f"mem_{t:X}", t, w
        return "mem" + op[at:], None, w

    def const(self, t, w):
        sec = self.s.img.sec(t)
        if sec is None or sec.write or not w:
            return None
        b = self.s.img.read(t, w)
        return b if b and len(b) == w else None

    def line(self, a, size, mn, ops):
        """(C text or None to hide it, note, True if its result feeds a decision), or False if this is not a vector instruction"""
        if a in self.targets:
            self._reset()
        base = mn.split()[-1]
        if base == "call":
            self.k = {r: v for r, v in self.k.items() if r in self.saved}
            self.k = {r: v[:16] for r, v in self.k.items()}
            return False
        if base[0] == "j" or base.startswith("ret") or base in ("int3", "ud2"):
            if base == "jmp" or base[0] != "j":
                self._reset()
            return False
        if "mm" not in ops and not base.startswith("vzero"):
            return False
        p = split(ops)
        regs = [REG.match(x) for x in p]
        res = self._line(a, size, base, ops, p, regs)
        # bookkeeping: whatever was written is unknown unless _line said otherwise
        if regs and regs[0] and not re.match(r"^v?(u?comis|ptest|testp)", base):
            n = int(regs[0][2])
            self.dirty.add(n)
            if self._new is None:
                self.k.pop(n, None)
            else:
                self.k[n] = self._new
        return res

    def _line(self, a, size, mn, ops, p, regs):
        self._new = None
        if mn.startswith("vzero"):
            if mn == "vzeroall":
                self._reset()
            else:
                self.k = {r: v[:16] for r, v in self.k.items()}
            return None, "", False
        t = []                                  # operand texts
        mem = None
        for x, r in zip(p, regs):
            if r:
                t.append(f"v{r[2]}")
            elif "[" in x:
                mem = self.mem(x, a, size, ops)
                b = self.const(mem[1], mem[2]) if mem[1] is not None and not MOVE.match(mn) and not SCALAR.match(mn) and "broadcast" not in mn else None
                t.append(show(b) if b else mem[0])
            else:
                t.append(x)
        d = int(regs[0][2]) if regs[0] else None
        root = mn[1:] if mn[0] == "v" else mn
        two = mn[0] != "v"                      # SSE form: destination is also the first source
        # zeroing
        if re.match(r"^(xorp[sd]|pxor[dq]?)$", root) and len({x for x in p}) == 1 and regs[0]:
            self._new = bytes(BYTES[regs[0][1]])
            return f"{t[0]} = 0;", "", False
        # whole-register moves
        if MOVE.match(mn) and len(p) == 2:
            w = BYTES[(regs[0] or regs[1])[1]]
            if regs[0] and regs[1]:
                self._new = self.k.get(int(regs[1][2]))
                self._new = self._new[:w] if self._new else None
                return f"{t[0]} = {t[1]};", "", False
            if regs[0]:
                if mem[1] is None and self.saves.get(d) == p[1].split("[")[1]:
                    return None, "", False      # restoring a saved register
                b = self.const(mem[1], w) if mem[1] is not None else None
                self._new = b
                return f"{t[0]} = {t[1]};", f"{w} bytes" + (f" = {show(b)}" if b else ""), False
            n = int(regs[1][2])
            if n in self.saved and n not in self.dirty and mem[1] is None:
                self.saves[n] = p[0].split("[")[1]
                return None, "", False          # saving a register the caller owns
            b = self.k.get(n)
            b = b[:w] if b and len(b) >= w else None
            return f"{t[0]} = {show(b) if b else t[1]};", f"{w} bytes", False
        # scalar and low-element moves
        m = SCALAR.match(mn)
        if m and len(p) == 2:
            w = {"ss": 4, "sd": 8, "d": 4, "q": 8}[m[1]]
            if regs[0] and mem:
                b = self.const(mem[1], w) if mem[1] is not None else None
                self._new = b + bytes(16 - w) if b else None
                return f"{t[0]} = {t[1]};", f"one {ELEM[m[1]][0]}, the rest 0" + (f" = {show(b)}" if b else ""), False
            if mem:
                b = self.k.get(int(regs[1][2]))
                return f"{t[0]} = {show(b[:w]) if b else t[1]};", f"one {ELEM[m[1]][0]}", False
            if regs[0]:
                return f"{t[0]} = {t[1]};", f"one {ELEM[m[1]][0]}, the rest 0", False
            return f"{t[0]} = {t[1]};", f"low {ELEM[m[1]][0]}", True
        # comparisons that set flags
        if re.match(r"^u?comis[sd]$", root):
            x, y = t[0], t[1]
            self.flags[a] = {"b": f"{x} < {y} or either is NaN", "ae": f"{x} >= {y}", "a": f"{x} > {y}", "be": f"{x} <= {y} or either is NaN",
                             "e": f"{x} == {y} or either is NaN", "ne": f"{x} != {y}", "p": f"{x} or {y} is NaN", "np": f"neither {x} nor {y} is NaN"}
            return f"compare({t[0]}, {t[1]});", f"one {ELEM[root[-2:]][0]}; sets the flags for the next branch", True
        if root in ("ptest", "testps", "testpd"):
            what = "all bits" if root == "ptest" else "sign bits only"
            x, y = (t[0], t[1]) if root == "ptest" else (f"signbits({t[0]})", f"signbits({t[1]})")
            z, c = (f"{x} == 0", f"{x} != 0") if t[0] == t[1] else (f"({x} & {y}) == 0", f"({x} & {y}) != 0")
            self.flags[a] = {"e": z, "ne": c, "b": f"({y} & ~{x}) == 0", "ae": f"({y} & ~{x}) != 0"}
            return f"test({t[0]} & {t[1]});", f"{what}; zero flag = none in common, carry = {t[1]} fully covered by {t[0]}", True
        if re.match(r"^p?movmsk(ps|pd|b)$", root):
            return f"{t[0]} = signbits({t[1]});", "one bit per " + ("byte" if root.endswith("b") else ELEM[root[-2:]][0]), True
        w = BYTES[regs[0][1]] if regs[0] else 16
        # fused multiply-add: the digits say which operands are multiplied
        m = re.match(r"^f(n?)m(add|sub)(132|213|231)([ps][sd])$", root)
        if m and len(p) == 3:
            x, y, z = {"132": (t[0], t[2], t[1]), "213": (t[1], t[0], t[2]), "231": (t[1], t[2], t[0])}[m[3]]
            return f"{t[0]} = {'-(' if m[1] else ''}{x} * {y}{')' if m[1] else ''} {'+' if m[2] == 'add' else '-'} {z};", self._count(m[4], w), False
        # arithmetic and logic
        m = re.match(r"^(add|sub|mul|div|min|max|and|or|xor|andn|sqrt)([ps][sd])$", root)
        if m:
            s = t[1:] if not two else t
            if m[1] == "sqrt":
                e = f"sqrt({s[-1]})"
            elif m[1] in ("min", "max"):
                e = f"{m[1]}({s[0]}, {s[1]})"
            elif m[1] == "andn":
                e = f"~{s[0]} & {s[1]}"
            else:
                e = f"{s[0]} {ARITH[m[1]]} {s[1]}"
            return f"{t[0]} = {e};", self._count(m[2], w), False
        m = re.match(r"^p(add|sub|and|or|xor|andn)([bwdq]?)$", root)
        if m:
            s = t[1:] if not two else t
            return f"{t[0]} = " + (f"~{s[0]} & {s[1]}" if m[1] == "andn" else f"{s[0]} {ARITH[m[1]]} {s[1]}") + ";", self._count(m[2], w) if m[2] else f"{w} bytes", False
        m = re.match(r"^cmp(\w*?)([ps][sd])$", root)
        if m and m[1] in PRED:
            s = t[1:] if not two else t
            o = PRED[m[1]]
            e = f"!({s[0]} {o[2:-1]} {s[1]})" if o.startswith("!(") else f"{s[0]} {o} {s[1]}"
            return f"{t[0]} = ({e}) ? all ones : 0;", self._count(m[2], w), False
        m = re.match(r"^pcmp(eq|gt)([bwdq])$", root)
        if m:
            s = t[1:] if not two else t
            return f"{t[0]} = ({s[0]} {'==' if m[1] == 'eq' else '>'} {s[1]}) ? all ones : 0;", self._count(m[2], w) + (", signed" if m[1] == "gt" else ""), False
        m = re.match(r"^cvtt?(s[sd])2u?si$", root)
        if m:
            return f"{t[0]} = (int){t[1]};", f"from {ELEM[m[1]][0]}, " + ("rounded toward zero" if "tt" in root else "rounded by the current mode"), True
        m = re.match(r"^cvtsi2(s[sd])$", root)
        if m:
            return f"{t[0]} = ({ELEM[m[1]][0]}){t[-1]};", "", False
        m = re.match(r"^cvt(s[sd])2(s[sd])$", root)
        if m:
            return f"{t[0]} = ({ELEM[m[2]][0]}){t[-1]};", "", False
        m = re.match(r"^broadcasts([sd])$", root)
        if m:
            n = 4 if m[1] == "s" else 8
            b = self.const(mem[1], n) if mem and mem[1] is not None else None
            self._new = b * (w // n) if b else None
            return f"{t[0]} = {{{t[1]} x{w // n}}};", f"every {ELEM['s' + m[1]][0]}" + (f" = {show(b)}" if b else ""), False
        args = t if two or not regs[0] else t[1:]
        note = "exact instruction, no simpler form"
        if regs[0]:
            return f"{t[0]} = {mn}({', '.join(args)});", note, False
        if mem and "[" in p[0]:
            return f"{t[0]} = {mn}({', '.join(t[1:])});", note, False
        return f"{t[0]} = {mn}({', '.join(t[1:])});", note, True

    @staticmethod
    def _count(e, w):
        name, n = ELEM[e]
        return f"one {name}" if e in ("ss", "sd") else f"{w // n} {name}s"
