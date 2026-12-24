"""Our own reader for console code (32-bit big-endian PowerPC, as in the Wii and GameCube).

It works from the bytes alone: where functions start, which instruction calls what, and which code reads or writes
which address. An address is often built in two steps (the upper half in one instruction, the lower half in a later one).
Such an address is reported only when the register holds the same value on every path that leads to its use."""
import bisect
import functools
import os
import re
import struct
import sys
from array import array

from . import dol
from .index import CALL, JCC, JMP, LEA, READ, VIA, WRITE
from .pe import EXEC, WRITABLE, Image as Base, Section, sha256
from .util import Fail, clean

M = 0xFFFFFFFF
ALWAYS = 0b10100                                                 # "branch always" in a conditional branch
LOAD = {32: 3, 33: 3, 34: 1, 35: 1, 40: 2, 41: 2, 42: 2, 43: 2, 46: 3, 48: 3, 49: 3, 50: 4, 51: 4, 56: 4, 57: 4}      # opcode: width code
STORE = {36: 3, 37: 3, 38: 1, 39: 1, 44: 2, 45: 2, 47: 3, 52: 3, 53: 3, 54: 4, 55: 4, 60: 4, 61: 4}
UPDATE = {33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55, 57, 61}    # these also move the base register
QUIET31 = {0, 32, 467, 151, 215, 407, 663, 727, 662, 918, 661, 725, 983, 54, 86, 246, 278, 470, 1014, 758, 598, 982, 854}   # compare, move to a special register, stores, cache hints
VOLATILE = (0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)                  # a call may change these


class Image(Base):
    kind, arch = "console", "ppc"
    order, machine, what = ">", 20, "PowerPC"                   # a subclass reads another console's processor
    found = "found by following the code"
    survives = vector_saved = frozenset()

    def __init__(self, path, view=None, meta=None):
        super().__init__(view or path)
        self.path, self.name = path, os.path.basename(path.rstrip("/\\"))
        self.zpath, self.meta = view or path, meta or {}
        self.zsha = self.meta.get("sha256") or sha256(self.zpath)
        self._ptrs = self._funcs = None

    def _headers(self):
        d, o = self.d, self.order
        if d[:7] != b"\x7fELF\x01" + (b"\x02" if o == ">" else b"\x01") + b"\x01" or struct.unpack_from(o + "H", d, 18)[0] != self.machine:
            raise Fail(f"{self.name} is not a 32-bit {self.what} program")
        self.entry, ph, sh = struct.unpack_from(o + "III", d, 24)
        pes, pn, ses, sn, sx = struct.unpack_from(o + "HHHHH", d, 42)
        raw = [struct.unpack_from(o + "10I", d, sh + ses * i) for i in range(min(sn, 4096))] if sh and sh + ses * sn <= len(d) else []
        names = raw[sx][4] if sx < len(raw) else 0
        self.shdr, self.sections = raw, []
        for n, ty, fl, va, off, sz, *_ in raw:
            if fl & 2 and sz and ty in (1, 8):
                e = d.find(b"\0", names + n, names + n + 60)
                nm = clean(d[names + n:e].decode("latin1")) if names and e > 0 else ""
                self.sections.append(Section(nm or f"section{len(self.sections)}", va, sz, off, 0 if ty == 8 else min(sz, max(0, len(d) - off)), (EXEC if fl & 4 else 0) | (WRITABLE if fl & 1 else 0)))
        if not self.sections:
            for i in range(min(pn, 256)):
                t, off, va, _, fs, ms, fl, _ = struct.unpack_from(o + "8I", d, ph + pes * i)
                if t == 1 and ms:
                    self.sections.append(Section(f"segment{i}", va, ms, off, min(fs, max(0, len(d) - off)), (EXEC if fl & 1 else 0) | (WRITABLE if fl & 2 else 0)))
        if not self.sections:
            raise Fail(f"{self.name} has nothing to load")
        self.sections.sort(key=lambda s: s.rva)
        self.base, self.size = 0, max(s.end for s in self.sections)
        if self.size > M:
            raise Fail(f"{self.name} does not fit into 32-bit addresses")
        self._lo = [s.rva for s in self.sections]

    def sec(self, r):
        i = bisect.bisect_right(self._lo, r) - 1
        return self.sections[i] if i >= 0 and r < self.sections[i].end else None

    def imports(self):
        return {}

    def exports(self):
        """{address: name} from the symbol table, when the file kept one"""
        out, d = {}, self.d
        for n, ty, fl, va, off, sz, link, *_ in self.shdr:
            if ty == 2 and link < len(self.shdr):
                st = self.shdr[link][4]
                for i in range(min(sz // 16, 1 << 20)):
                    nm, v, _, info, _, shndx = struct.unpack_from(self.order + "IIIBBH", d, off + 16 * i)
                    if nm and info & 15 in (0, 1, 2) and shndx and shndx < 0xFF00 and self.sec(v):
                        e = d.find(b"\0", st + nm, st + nm + 300)
                        out.setdefault(v, clean(d[st + nm:e if e > 0 else st + nm + 300].decode("latin1")))
        return out

    def words(self, s):
        """the bytes of a section as 32-bit numbers"""
        a = array("I", bytes(self.d[s.raw:s.raw + (s.rawsize & ~3)]))
        if (sys.byteorder == "little") != (self.order == "<"):
            a.byteswap()
        return a

    def pointers(self):
        """[(site, target)]: addresses stored in data. A module records each one; in a main game file they are recognised by their value"""
        if self._ptrs is None:
            known = {s: t for s, t in self.meta.get("pointers", []) if self.sec(t)}
            if not self.meta.get("exact"):
                lo, hi = self._lo[0], self.size
                for s in self.sections:
                    if s.exec or not s.rawsize:
                        continue
                    for i, v in enumerate(self.words(s)):
                        if lo <= v < hi and self.sec(v) and (not v & 3 or not self.sec(v).exec):
                            known.setdefault(s.rva + 4 * i, v)
            self._ptrs = sorted(known.items())
        return self._ptrs

    @functools.cache                                             # noqa: B019  one image lives as long as the program that reads it
    def bases(self):
        """{13: address, 2: address}: the two registers a game sets once at its start and then uses to reach small data"""
        found = {13: {}, 2: {}}                                  # value -> the first place that sets it
        for s in self.sections:
            if not s.exec:
                continue
            w = self.words(s)
            for i in range(len(w) - 1):
                x = w[i]
                if x >> 16 in (0x3DA0, 0x3C40):
                    r, y = (13 if x >> 16 == 0x3DA0 else 2), w[i + 1]
                    if y >> 16 == (0x61AD if r == 13 else 0x6042):
                        found[r].setdefault((x & 0xFFFF) << 16 | y & 0xFFFF, s.rva + 4 * i)
                    elif y >> 16 == (0x39AD if r == 13 else 0x3842):
                        found[r].setdefault((((x & 0xFFFF) << 16) + (y & 0xFFFF) - ((y & 0x8000) << 1)) & M, s.rva + 4 * i)
        if len(found[13]) == 1 and len(found[2]) > 1:            # other code may borrow register 2. The start code sets both side by side
            at = next(iter(found[13].values()))
            found[2] = {v: a for v, a in found[2].items() if abs(a - at) <= 32}
        near = lambda v: any(s.rva < v + 0x8000 and s.end > v - 0x8000 for s in self.sections)      # noqa: E731  it points up to 32 KB past the data it reaches
        return {r: next(iter(v)) for r, v in found.items() if len(v) == 1 and near(next(iter(v)))}

    def unwind(self):
        """[(start, end, start)] of every function, found by following the code"""
        if self._funcs is None:
            self._funcs = functions(self)
        return self._funcs


def open_image(path):
    """a main game file, a module, a game folder, or a PowerPC program in ELF form"""
    if not os.path.isdir(path):
        with open(path, "rb") as f:
            if f.read(4) == b"\x7fELF":
                return Image(path)
    from .zword import mine
    fp = dol.fingerprint(path) if os.path.isdir(path) else sha256(path)
    v, meta = dol.view(path, mine(os.path.join("work", fp[:32])))
    return Image(path, v, meta)


def _target(x, a):
    """where the branch instruction x at address a goes: (target, is a call, is conditional), or None"""
    op = x >> 26
    if op == 18:
        li = x & 0x03FFFFFC
        li -= (li & 0x02000000) << 1
        return (li if x & 2 else a + li) & M, x & 1, False
    if op == 16:
        bd = x & 0xFFFC
        bd -= (bd & 0x8000) << 1
        return (bd if x & 2 else a + bd) & M, x & 1, (x >> 21) & ALWAYS != ALWAYS
    return None


def _ends(x):
    """does control never go on to the next instruction? (return, jump, jump through a register)"""
    op = x >> 26
    if op == 18:
        return not x & 1
    if op == 16:
        return (x >> 21) & ALWAYS == ALWAYS and not x & 1
    if op == 19:
        xo = (x >> 1) & 0x3FF
        return xo == 50 or xo in (16, 528) and (x >> 21) & ALWAYS == ALWAYS and not x & 1
    return False


def _back(w, base, lo, ti):
    """does the code at ti soon branch back into [lo, ti)?"""
    for k in range(ti, min(len(w), ti + 48)):
        if not w[k]:
            return False
        t = _target(w[k], base + 4 * k)
        if t and not t[1] and lo <= (t[0] - base) >> 2 < ti:
            return True
    return False


def table_cases(img):
    """places that a run of neighbouring pointers leads to: the cases of a jump table"""
    ptrs, cases = img.pointers(), set()
    i = 0
    while i < len(ptrs):
        j = i
        while j + 1 < len(ptrs) and ptrs[j + 1][0] == ptrs[j][0] + 4:
            j += 1
        run = [t for _, t in ptrs[i:j + 1]]
        if len(run) >= 3 and max(run) - min(run) < 0x10000 and img.is_code(run[0]):
            cases.update(run)
        i = j + 1
    return cases


def functions(img):
    names = {a for a in img.exports() if img.is_code(a)}
    cases = table_cases(img)
    out = []
    for s in img.sections:
        if not s.exec or not s.rawsize:
            continue
        w, base = img.words(s), s.rva
        n = len(w)
        calls = set()
        for i, x in enumerate(w):
            if x >> 26 == 18 and x & 1:
                calls.add(_target(x, base + 4 * i)[0])
        starts = calls | names | {img.entry}
        i = 0
        while i < n:
            if not w[i]:                                         # zero bytes between functions
                i += 1
                continue
            start, far, table, jumps = i, i, False, []           # far: the furthest place a branch inside the function leads to
            while i < n:
                x, a = w[i], base + 4 * i
                if i != start and (a in starts or not x and far < i):
                    break
                t = _target(x, a)
                if t and not t[1]:
                    ti = (t[0] - base) >> 2
                    if start <= ti < n and base <= t[0] and (t[0] not in starts or t[0] == base + 4 * start):
                        if t[2] or ti <= i:
                            far = max(far, ti)
                        elif ti - i < 0x2000:
                            jumps.append(ti)                     # a plain jump forward: into this function, or a jump to another one that never comes back
                elif x >> 26 == 19 and (x >> 1) & 0x3FF == 528 and not x & 1:
                    table = True
                i += 1
                if _ends(x) and far < i:
                    if table and i < n and base + 4 * i in cases and base + 4 * i not in starts:
                        far = i                                  # a case of this function's jump table follows
                        continue
                    # The function seems to end here. A forward jump belongs to it only if it lands right here,
                    # or if the code it lands on branches back to here (a loop entered at its test).
                    inside = [ti for ti in jumps if ti == i or ti > i and _back(w, base, i, ti)]
                    if inside:
                        far = max(inside)
                        continue
                    break
            out.append((base + 4 * start, base + 4 * i, base + 4 * start))
    return out


def _flow(w, lo, st0, refs):
    """follow the values of registers through one function and report addresses that are used. w: its instructions"""
    n = len(w)
    lead = {0}
    for i, x in enumerate(w):
        t = _target(x, lo + 4 * i)
        if t:
            ti = (t[0] - lo) >> 2
            if 0 <= ti < n and t[0] >= lo and not t[1]:
                lead.add(ti)
            lead.add(i + 1)
        elif _ends(x):
            lead.add(i + 1)
    order = sorted(x for x in lead if x < n)
    nxt = dict(zip(order, order[1:] + [n]))
    come = {b: None for b in order}                              # what is known on entering a block; None: not reached yet
    come[0] = dict(st0)

    def run(b, st, out):
        for i in range(b, nxt[b]):
            _step(w[i], lo + 4 * i, st, st0, out)
        x = w[nxt[b] - 1]
        t = _target(x, lo + 4 * (nxt[b] - 1))
        to = []
        if t and not t[1] and 0 <= (t[0] - lo) >> 2 < n and t[0] >= lo:
            to.append((t[0] - lo) >> 2)
        if not _ends(x) and nxt[b] < n:
            to.append(nxt[b])
        return to

    todo, turns = [0], 0
    while todo and turns < 40 * len(order) + 100:
        turns += 1
        b = todo.pop()
        st = dict(come[b])
        for t in run(b, st, None):
            old = come[t]
            new = st if old is None else {r: v for r, v in old.items() if st.get(r) == v}
            if old is None or len(new) != len(old):
                come[t] = dict(new)
                todo.append(t)
    if todo:                                                     # it did not settle: believe only what the start code set
        come = {b: None for b in order}
    for b in order:
        run(b, dict(come[b]) if come[b] is not None else dict(st0), refs)


def _step(x, a, st, st0, out):
    op, rd, ra, imm = x >> 26, (x >> 21) & 31, (x >> 16) & 31, x & 0xFFFF
    simm = imm - ((imm & 0x8000) << 1)
    if op == 15:                                                 # set or add the upper half
        if not ra:
            st[rd] = imm << 16
        elif ra in st:
            st[rd] = (st[ra] + (simm << 16)) & M
        else:
            st.pop(rd, None)
    elif op == 14:                                               # add the lower half: the address is complete
        if ra and ra in st:
            st[rd] = v = (st[ra] + simm) & M
            if out is not None:
                out.append((a, v, LEA, 0))
        else:
            st.pop(rd, None)
    elif op == 24:
        if rd in st and (imm or ra != rd):
            st[ra] = v = st[rd] | imm
            if out is not None and imm:
                out.append((a, v, LEA, 0))
        elif rd not in st:
            st.pop(ra, None)
    elif op in LOAD or op in STORE:
        d = simm
        if op >= 56:
            d = (x & 0xFFF) - ((x & 0x800) << 1)
        if ra and ra in st:
            v = (st[ra] + d) & M
            if out is not None:
                out.append((a, v, READ if op in LOAD else WRITE, LOAD.get(op) or STORE[op]))
            if op in UPDATE:
                st[ra] = v
        elif op in UPDATE:
            st.pop(ra, None)
        if op in (32, 33, 34, 35, 40, 41, 42, 43):
            st.pop(rd, None)
        elif op == 46:
            for r in range(rd, 32):
                st.pop(r, None)
    elif op == 31:
        xo = (x >> 1) & 0x3FF
        if xo == 444 and rd == (x >> 11) & 31:                   # copy one register to another
            if rd in st:
                st[ra] = st[rd]
            else:
                st.pop(ra, None)
        elif xo not in QUIET31:
            st.pop(rd, None)
            st.pop(ra, None)
    elif op in (7, 8, 12, 13):
        st.pop(rd, None)
    elif op in (20, 21, 23, 25, 26, 27, 28, 29, 4):
        st.pop(ra, None)
    elif op in (16, 18, 19):
        if x & 1 and (op != 19 or (x >> 1) & 0x3FF in (16, 528)):
            for r in VOLATILE:
                st.pop(r, None)
    elif op not in (3, 10, 11, 59, 63):                          # anything we do not know: forget everything
        st.clear()
        st.update(st0)


def scan(img, ents):
    """(rows for the raw index, instructions, paired-number instructions, undecodable, references found by following registers)"""
    rows, count, ps, bad, traced = [], 0, 0, 0, 0
    st0 = img.bases()
    by_sec = {}
    for b, e, _ in ents:
        by_sec.setdefault(img.sec(b), []).append((b, e))
    for s, fs in by_sec.items():
        w = img.words(s)
        for b, e in fs:
            f = w[(b - s.rva) >> 2:(e - s.rva) >> 2]
            count += len(f)
            for i, x in enumerate(f):
                a = b + 4 * i
                op = x >> 26
                if op == 4 or op in (56, 57, 60, 61):
                    ps += 1
                elif not x:
                    bad += 1
                t = _target(x, a)
                if t and (t[1] or not b <= t[0] < e):
                    rows.append((t[0] << 48) | (a << 16) | ((CALL if t[1] else JCC if t[2] else JMP) << 4))
            refs = []
            _flow(f, b, st0, refs)
            for a, v, k, wd in refs:
                if img.sec(v):
                    rows.append((v << 48) | (a << 16) | VIA | (k << 4) | wd)
                    traced += 1
    return rows, count, ps, bad, traced


MATHS = {"fadd": "{1} + {2}", "fsub": "{1} - {2}", "fmul": "{1} * {2}", "fdiv": "{1} / {2}", "fmr": "{1}", "fneg": "-{1}", "fabs": "fabs({1})", "fnabs": "-fabs({1})",
         "frsp": "(float){1}", "fctiwz": "(int){1}", "fctiw": "round({1})", "fsel": "{1} >= 0 ? {2} : {3}", "fmadd": "{1} * {2} + {3}", "fmsub": "{1} * {2} - {3}",
         "fnmadd": "-({1} * {2} + {3})", "fnmsub": "-({1} * {2} - {3})", "fres": "about(1 / {1})", "frsqrte": "about(1 / sqrt({1}))"}
SPOT = re.compile(r"(-?(?:0x[0-9a-f]+|\d+))\(r(\d+)\)")


def maths(img, op, args, to=None):
    """one instruction on decimal numbers as a line of C, or None. f0 to f31 and r0 to r31 are the processor's own registers.
    to: the address it reads or writes, when the index knows it"""
    a = args.split(", ")
    m = re.fullmatch(r"(lf|stf)([sd])(u?)(x?)", op)
    if m:
        kind, s = ("float", 4) if m[2] == "s" else ("double", 8)
        reg = lambda x: "ppc32_r1" if x == "r1" else x               # noqa: E731
        if m[4]:
            where, up = (f"{reg(a[1])} + {a[2]}" if a[1] not in ("0", "r0") else a[2]), a[1]
        else:
            p = SPOT.fullmatch(a[1])
            if not p:
                return None
            v, up = int(p[1], 0), "r" + p[2]
            at = img.bases().get(int(p[2]))
            if at is not None:
                b = img.read(at + v, s) if m[1] == "lf" and p[2] == "2" else None
                if b and len(b) == s:                                # register 2 leads to the constants
                    return f"{a[0]} = {struct.unpack('>f' if s == 4 else '>d', b)[0]:.7g};"
                where = f"&{at + v:X}"
            elif to is not None and not m[3]:                    # an address built in two steps: the index followed it
                b = img.read(to, s) if m[1] == "lf" else None
                return f"{a[0]} = *({kind}*)(&{to:X});" + (f"   // {struct.unpack('>f' if s == 4 else '>d', b)[0]:.7g} in the file" if b and len(b) == s else "") if m[1] == "lf" else f"*({kind}*)(&{to:X}) = {a[0]};"
            else:
                where = f"{reg(up)} {'-' if v < 0 else '+'} {abs(v):#x}"
        w = f"*({kind}*)({where})"
        return (f"{a[0]} = {w};" if m[1] == "lf" else f"{w} = {a[0]};") + (f" {up} = {where};" if m[3] else "")
    q = MATHS.get(op) or MATHS.get(op[:-1] if op[-1] == "s" else "")
    if q and len(a) == q.count("{") + 1:
        return f"{a[0]} = {q.format(*a)};"
    return None
