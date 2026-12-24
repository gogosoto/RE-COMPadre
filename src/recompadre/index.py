"""The raw index: every direct reference in the program, decoded by Capstone from the original bytes.

It is built without zword, so the two can be checked against each other. It covers memory that has no
bytes in the file (.bss globals) and every AVX instruction.
"""
import bisect
import json
import mmap
import os
import re
import sys
import time
from array import array

import capstone

from .trace import trace
from .util import Lock, atomic

FORMAT = 2
KINDS = ["call", "jmp", "jcc", "address-taken", "read", "write", "read+write", "call-through-slot",
         "jmp-through-slot", "absolute-imm", "pointer", "image-relative?"]
CALL, JMP, JCC, LEA, READ, WRITE, RW, CALLSLOT, JMPSLOT, IMM, PTR, REL = range(12)
CODE_KINDS = {CALL, JMP, JCC, CALLSLOT, JMPSLOT}
VIA, TABLE = 0x100, 0x200          # flags on a row: found by following a register; base of an indexed access
WIDTH = [0, 1, 2, 4, 8, 16, 32, 64, 10, 6]
WNAME = {"byte": 1, "word": 2, "dword": 3, "qword": 4, "xmmword": 5, "ymmword": 6, "zmmword": 7,
         "xword": 8, "tbyte": 8, "fword": 9}

RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
DISP = re.compile(r"\[(?!rip)[^\]]*\+ (0x[0-9a-f]{4,8})\]")
SIZE = re.compile(r"(\w+) ptr (?:\w\w:)?$")
READ_FIRST = re.compile(r"^(cmp|test|push|bt$|v?ucomis|v?comis|prefetch|mul|div|idiv|fld|fild|fadd|fmul|"
                        r"ldmxcsr|vldmxcsr|clflush|clwb|nop|vptest|vtest|fxrstor|xrstor)")
WRITE_FIRST = re.compile(r"^(mov|vmov|set|vextract|v?pextr|extractps|stmxcsr|vstmxcsr|fst|fist|vcvtps2ph|"
                         r"vmaskmov|vpmaskmov|vpscatter|vscatter|fxsave|xsave|pop|rep stos|stos|v?compress|vpcompress)")
UNARY_RW = {"inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror", "rcl", "rcr"}


def decoder(arch="x86"):
    if arch == "mips":
        from .psx import Decoder
        return Decoder()
    m = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64) if arch == "x86" else capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_PS)
    m.detail = False
    return m


def classify(mn, ops, at):
    """(kind, width code) of the memory operand that starts at ops[at]"""
    m = SIZE.search(ops[:at])
    w = WNAME.get(m[1], 0) if m else 0
    if mn == "lea":
        return LEA, 0
    if mn.endswith("call"):
        return CALLSLOT, w
    if mn.endswith("jmp"):
        return JMPSLOT, w
    if "," in ops[:at] or READ_FIRST.match(mn):
        return READ, w
    if WRITE_FIRST.match(mn):
        return WRITE, w
    if "," not in ops[at:] and mn.split()[-1] not in UNARY_RW:
        return READ, w
    return RW, w


class Index:
    FILES = {"to_key": "Q", "to_meta": "H", "from_key": "Q", "from_meta": "H", "fstart": "I", "fend": "I", "fparent": "I"}

    def __init__(self, img, work, exports):
        self.img, self.exports = img, exports
        self.dir = os.path.join(work, f"index-{FORMAT}")
        meta = os.path.join(self.dir, "meta.json")
        if not os.path.isfile(meta):
            os.makedirs(self.dir, exist_ok=True)
            with Lock(os.path.join(work, "index")):
                if not os.path.isfile(meta):
                    self._build(meta)
        with open(meta) as f:
            self.meta = json.load(f)
        for n, t in self.FILES.items():
            p = os.path.join(self.dir, n)
            if os.path.getsize(p) == 0:
                setattr(self, n, memoryview(b"").cast(t))
                continue
            with open(p, "rb") as fh:
                setattr(self, n, memoryview(mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)).cast(t))
        self._kidmap = None

    # ------------------------------------------------------------ build
    def _build(self, meta):
        img, t0 = self.img, time.time()
        code = [s for s in img.sections if s.exec and s.rawsize]
        total = sum(min(s.vsize or s.rawsize, s.rawsize) for s in code)
        if total > 20_000_000:
            print(f"recompadre: building the raw index once ({total / 1e6:.0f} MB of code, about {total / 1.1e6:.0f} s)...",
                  file=sys.stderr, flush=True)
        ents = [x for x in img.unwind() if 0 <= min(x) and max(x) <= img.size]        # a damaged file may name places outside itself
        pend = {b: e for b, e, _ in ents}
        md = decoder()
        md.skipdata = True
        size, d = img.size, img.d
        rows, count, vec, bad, traced = [], 0, 0, 0, 0
        slots = set(img.imports())
        split = {}                                # functions stored in several parts: {any part's start: [(start, end)]}
        for b, e, p in ents:
            split.setdefault(p, []).append((b, e))
        split = {b: v for v in split.values() if len(v) > 1 for b, _ in v}
        ptrs = list(img.pointers())
        const = {a: t for a, t in ptrs if not img.sec(a).write}      # pointers in read-only memory
        first_data = min((s.rva for s in img.sections if not s.exec), default=0)
        if img.arch != "x86":                                    # console code has a reader of its own
            from . import ppc, psx
            rows, count, vec, bad, traced = (ppc if img.arch == "ppc" else psx).scan(img, ents)
            code = []
        for s in code:
            lo, hi = s.rva, s.rva + min(s.vsize or s.rawsize, s.rawsize)
            starts = sorted({b for b, _, _ in ents if lo <= b < hi} | {lo})
            delta = s.raw - s.rva
            for i, fs in enumerate(starts):
                fe = pend.get(fs, fs)            # [fs,fe) has unwind data; [fe,e) is padding or leaf functions
                e = starts[i + 1] if i + 1 < len(starts) else hi
                ins, rip, edges, useful = list(md.disasm_lite(d[fs + delta:e + delta], fs)), {}, {}, False
                for a, sz, mn, ops in ins:
                    count += 1
                    c0 = mn[0]
                    if c0 == "v":
                        vec += 1
                    elif c0 == ".":
                        bad += 1
                        continue
                    if "rip" in ops:
                        m = RIP.search(ops)
                        if m:
                            v = int(m[2], 0)
                            t = a + sz + (v if m[1] == "+" else -v)
                            if 0 <= t < size:
                                k, w = classify(mn, ops, m.start())
                                rows.append((t << 48) | (a << 16) | (k << 4) | w)
                                rip[a] = t
                                useful = useful or k == LEA or t in slots or t in const
                            continue
                    if (c0 == "j" or mn == "call") and ops[:2] == "0x":
                        t = int(ops, 16)
                        if 0 <= t < size:
                            if fs <= t < e and c0 == "j":
                                edges.setdefault(t, []).append(a)
                            k = CALL if c0 == "c" else JMP if mn == "jmp" else JCC
                            if k and a < fe and fs <= t < fe:
                                continue                      # branch inside its own function
                            if k == JCC and a >= fe and fe <= t < e:
                                continue
                            rows.append((t << 48) | (a << 16) | (k << 4))
                    elif "+ 0x" in ops and "[" in ops:
                        m = DISP.search(ops)
                        if m:
                            t = int(m[1], 16)
                            q = img.sec(t) if first_data <= t < size and t >= 0x10000 else None
                            if q and not q.exec:
                                rows.append((t << 48) | (a << 16) | (REL << 4) | classify(mn, ops, ops.index("["))[1])
                if useful:
                    for chunk in self._chunks(ins, fs, fe, split):
                        if not any(x[0] in rip for x in chunk):
                            continue
                        for a, t, mn, ops, at, tab in trace(chunk, rip, size, edges, slots, const.get, img.survives):
                            k, w = (((CALLSLOT if mn == "call" else JMPSLOT) if t in slots else CALL if mn == "call" else JMP), 4) if at < 0 else classify(mn, ops, at)
                            rows.append((t << 48) | (a << 16) | VIA | (TABLE if tab else 0) | (k << 4) | w)
                            traced += 1
        nptr = 0
        for site, t in ptrs:
            rows.append((t << 48) | (site << 16) | ((IMM if img.is_code(site) else PTR) << 4) | 4)
            nptr += 1
        self._save(rows, "to")
        m32 = 0xFFFFFFFF
        self._save([(((x >> 16) & m32) << 48) | ((x >> 48) << 16) | (x & 0xFFFF) for x in rows], "from")
        for n, k in (("fstart", 0), ("fend", 1), ("fparent", 2)):
            atomic(os.path.join(self.dir, n), array("I", [x[k] for x in ents]).tobytes())
        atomic(meta, json.dumps({
            "format": FORMAT, "built_seconds": round(time.time() - t0, 1), "instructions": count, "vector_instructions": vec,
            "undecodable_spots": bad, "references": len(rows), "traced_through_registers": traced, "absolute_pointers": nptr, "unwind_entries": len(ents),
            "functions_with_unwind_data": sum(1 for b, _, p in ents if b == p)}, indent=1))

    @staticmethod
    def _chunks(ins, fs, fe, split):
        """instruction lists that can be followed on their own: one per function"""
        if fs not in split:
            c = [x for x in ins if x[0] < fe]
            if c:
                yield c
        # after fe: functions without unwind data, one after another, separated by padding
        cur, ended = [], False
        for x in ins:
            if x[0] < fe:
                continue
            mn = x[2]
            if mn == "int3" or ended and mn.split()[-1] == "nop":
                if cur:
                    yield cur
                cur = []
                continue
            cur.append(x)
            ended = mn == "jmp" or mn.startswith("ret")
        if cur:
            yield cur

    def _save(self, rows, name):
        rows.sort()
        atomic(os.path.join(self.dir, name + "_key"), array("Q", [x >> 16 for x in rows]).tobytes())
        atomic(os.path.join(self.dir, name + "_meta"), array("H", [x & 0xFFFF for x in rows]).tobytes())

    # ------------------------------------------------------------ queries
    def _scan(self, key, meta, lo, hi):
        i, n = bisect.bisect_left(key, lo << 32), len(key)
        while i < n:
            x = key[i]
            if x >> 32 >= hi:
                return
            m = meta[i]
            yield x >> 32, x & 0xFFFFFFFF, (m >> 4) & 15, WIDTH[m & 15], m & 0x300
            i += 1

    def to(self, r, end=None):
        """(target, site, kind, width, flags) for references to r, or to [r, end)"""
        return self._scan(self.to_key, self.to_meta, r, end or r + 1)

    def out(self, lo, hi):
        """(site, target, kind, width, flags) for references made from [lo, hi)"""
        return self._scan(self.from_key, self.from_meta, lo, hi)

    def covering(self, r):
        """accesses that start below r and are wide enough to touch it"""
        return [x for x in self.to(max(0, r - 63), r) if x[2] in (READ, WRITE, RW) and x[0] + x[3] > r]

    def entry(self, r):
        i = bisect.bisect_right(self.fstart, r) - 1
        return i if i >= 0 and r < self.fend[i] else None

    def _kids(self, start):
        j = bisect.bisect_left(self.fstart, start)
        if j >= len(self.fstart) or self.fstart[j] != start:
            return []
        if self._kidmap is None:
            self._kidmap = {}
            for i, p in enumerate(self.fparent):
                if self.fstart[i] != p:
                    self._kidmap.setdefault(p, []).append(i)
        return [j] + self._kidmap.get(start, [])

    def func(self, r):
        """(start, end, how we know) of the function that contains r, or None"""
        s = self.img.sec(r)
        if not s or not s.exec:
            return None
        i = self.entry(r)
        if i is not None:
            p = self.fparent[i]
            end = None
            for lo, hi in sorted((self.fstart[q], self.fend[q]) for q in self._kids(p)):
                if end is None and lo == p or lo == end:
                    end = hi
            return p, end, self.img.found + ("" if p == self.fstart[i] else f", split part at {self.fstart[i]:X}")
        i = bisect.bisect_right(self.fstart, r) - 1
        lo = max(self.fend[i] if i >= 0 else s.rva, s.rva)
        hi = min(self.fstart[i + 1] if i + 1 < len(self.fstart) else s.end, s.end)
        c = {t for t, site, k, w, _ in self.to(lo, hi) if k in (CALL, LEA, IMM, PTR) or (k == JMP and not lo <= site < hi)}
        c |= {t for t in self.exports if lo <= t < hi}
        if lo <= self.img.entry < hi:
            c.add(self.img.entry)
        c = sorted(c)
        j = bisect.bisect_right(c, r) - 1
        if j < 0:
            return None
        body = self.img.read(c[j], (c[j + 1] if j + 1 < len(c) else hi) - c[j])
        body = (body or b"").rstrip(b"\xcc")
        if r >= c[j] + len(body):
            return None
        return c[j], c[j] + len(body), "no unwind data; start inferred from calls, pointers or exports"

    def parts(self, start):
        """every code range of a function, including split parts"""
        r = sorted((self.fstart[i], self.fend[i]) for i in self._kids(start))
        if r:
            return r
        f = self.func(start)
        return [(f[0], f[1])] if f else []
