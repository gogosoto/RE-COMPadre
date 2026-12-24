"""One open program: both engines, names, notes, and the functions that compare them."""
import json
import os
import re

from . import index as ix, ppc
from .index import CALL, CALLSLOT, CODE_KINDS, IMM, JMP, JMPSLOT, LEA, PTR, READ, REL, WRITE
from .elf import open_image
from .project import Notes
from .psx import _moves
from .util import Fail, Lock, atomic, clean, short
from .vector import Vectors
from .zword import Zword

LOGIC = re.compile(r"^(vmov[dq] (r|e)|v?pmovmskb|v?movmsk|v?ptest|vtest|v?u?comis|v?cvtt?s[sd]2u?si|v?pextr|kortest|ktest|kmov\w (r|e))")
COND = re.compile(r"__x86_cond_(\w+)\(unknown_flags_([0-9a-f]+)\)")
ALIAS = {"z": "e", "nz": "ne", "c": "b", "nc": "ae", "nae": "b", "nb": "ae", "nbe": "a", "na": "be", "pe": "p", "po": "np"}
OPAQUE = re.compile(r"__opaque\((?:\"[^\"]*\"|[^()])*\)")


class Session:
    def __init__(self, project, target=None):
        self.project = project
        self.target, path, self.cfg, self.work = project.target(target)
        self.img = open_image(path)
        self.base, self.size = self.img.base, self.img.size
        self.exports = self.img.exports()
        self.imports = self.img.imports()
        self.ix = ix.Index(self.img, self.work, self.exports)
        self.saved = {int(k, 16): clean(str(v["name"])) for k, v in self.cfg.get("names", {}).items()}
        self.names = dict(self.saved)
        for r, n in self.exports.items():
            self.names.setdefault(r, short(n))
        self.thunks = {}
        for slot, (lib, n) in self.imports.items():
            for _, site, k, *_ in self.ix.to(slot):
                b = self.img.read(site, 3) or b""
                if k == JMPSLOT and (b[:2] == b"\xff\x25" or b == b"\xf2\xff\x25") and self.ix.entry(site) is None:
                    for t in (site, site - 4) if self.img.read(site - 4, 4) == b"\xf3\x0f\x1e\xfa" else (site,):      # endbr64 may come first
                        self.thunks[t] = slot
                        self.names.setdefault(t, short(n))
        self._z = self._notes = None
        self._ctext = {}
        self.md = ix.decoder(self.img.arch)

    @property
    def z(self):
        if self._z is None:
            self._z = Zword(getattr(self.img, "zpath", self.img.path), getattr(self.img, "zsha", self.cfg["sha256"]), self.base, self.work)
            if self.img.arch != "x86":
                self._teach(self._z)
            if self.img.arch == "mips":                          # its quick callers and callees are empty on this processor
                self._z.swept = [b for b, p in zip(self.ix.fstart, self.ix.fparent) if b == p]
        return self._z

    def _teach(self, z):
        """zword finds console functions only by following calls from the start, and misses most. It is told where ours begin.
        What each function calls and touches it still reads by itself, so those answers can be compared"""
        done = os.path.join(self.work, f"starts-{z.sha[:16]}-{len(self.ix.fstart)}.json")
        if not os.path.isfile(done):
            self._tell(z, done)
        with open(done) as f:
            self.taught = json.load(f)

    def _tell(self, z, done):
        own = z.info()["functions"]
        with Lock(done):
            if os.path.isfile(done):
                return
            fs, n = list(self.ix.fstart), 0
            for k in range(0, len(fs), 4096):
                p = os.path.join(self.work, "starts.txt")
                atomic(p, "".join(f"0x{a:x}\n" for a in fs[k:k + 4096]))
                j = json.loads(z._run(["define-function", z.sha, "--from", p, "--by", "agent", "--author", "recompadre", "--budget-ms", "600000", "--store", z.store]))
                n += j.get("defined", 0)
            if n != len(fs):
                raise Fail(f"zword took only {n:,} of our {len(fs):,} function starts")
            atomic(done, json.dumps({"own": own, "of": len(fs), "total": json.loads(z.raw("sweep-prepare"))["candidate_count"]}))

    @property
    def notes(self):
        if self._notes is None:
            self._notes = Notes(self.project, self.img, self.work)
        return self._notes

    # ------------------------------------------------------------ addresses and names
    def addr(self, s):
        """RVA or full address in hex (0x optional), sub_/FUN_ names, saved names, exports, imports"""
        s = s.strip().strip("`")
        for r, n in self.names.items():
            if n == s and r not in self.thunks:
                return r
        for r in self.thunks:
            if self.names.get(r) == s:
                return r
        for r, n in self.exports.items():
            if n == s:
                return r
        for r, (_, n) in self.imports.items():
            if s in (n, short(n)):
                return r
        m = re.fullmatch(r"(?:(?:sub|FUN|DAT|LAB|loc|g)_)?(?:0x)?([0-9a-fA-F]+)h?", s)
        if not m:
            raise Fail(f"'{s}' is not an address, a saved name, an export or an import. `strings` and `imports` search text.")
        v = int(m[1], 16)
        r = v - self.base if v >= self.base else v
        if not 0 <= r < self.size:
            raise Fail(f"{s} is not inside {self.img.name}: RVAs go up to {self.size:X}, full addresses from {self.base:X} to "
                       f"{self.base + self.size:X}. Check for a lost or doubled digit.")
        return r

    def addr_ok(self, name, r):
        """does this name lead back to r?"""
        try:
            return self.addr(name) in self.same(r)
        except Fail:
            return False

    def nm(self, r):
        if r in self.names:
            return self.names[r]
        if r in self.imports:
            return self.imports[r][0] + "!" + short(self.imports[r][1])
        return None

    def label(self, r):
        n = self.nm(r)
        return f"{r:X}" + (f" {n}" if n else "")

    def fn(self, r):
        return self.ix.func(r)

    def owner(self, site):
        f = self.fn(site)
        if not f:
            return "(not inside any known function)"
        return f"in {self.label(f[0])}" + (f"+{site - f[0]:X}" if site >= f[0] else " (split part)")

    def same(self, r):
        """an import slot and its thunks are the same function"""
        s = {r}
        if r in self.thunks:
            s.add(self.thunks[r])
        if r in self.imports:
            s |= {t for t, sl in self.thunks.items() if sl == r}
        return s

    # ------------------------------------------------------------ instructions
    def deco(self, a, size, mn, ops):
        note = []
        if self.img.arch != "x86":
            mips = self.img.arch == "mips"
            jump = mn[0] in "bj" if mips else mn[0] == "b"
            m = re.search(r"0x[0-9a-f]+$", ops) if jump else None
            if m:
                t = int(m[0], 16)
                ops = ops[:m.start()] + f"{t:X}"
                if self.nm(t):
                    note.append(self.nm(t))
            if mn in ("jal", "jalr", "bal", "bgezal", "bltzal") if mips else mn[0] == "b" and mn.rstrip("+-").rstrip("a").endswith("l"):
                note.append(f"returns to {a + (8 if mips else 4):X}")
            if mn == "cop2":
                note.append("a command to the console's 3D maths unit")
            for _, t, k, *_ in self.ix.out(a, a + 1) if not jump else ():
                n = self.nm(t)
                tx = None if n else self.img.text_at(t)
                note.append(f"{ix.KINDS[k]} {t:X}" + (f" {n}" if n else f" text {tx}" if tx else ""))
            return ops, note
        m = ix.RIP.search(ops)
        if m:
            v = int(m[2], 0)
            t = a + size + (v if m[1] == "+" else -v)
            wide = 32 if "ymmword" in ops else 16 if "xmmword" in ops else 0
            before = ops[:m.start()]
            ops = before + f"[{t:X}]" + ops[m.end():]
            n = self.nm(t)
            tx = None if n else self.img.text_at(t)
            if n:
                note.append(n)
            elif tx:
                note.append("text " + tx)
            if wide and mn != "lea" and "," in before:
                b = self.img.read(t, wide)
                if b:
                    note.append("= " + " ".join(b[i:i + 4].hex() for i in range(0, len(b), 4)))
        elif ops[:2] == "0x" and (mn.endswith("call") or mn[0] == "j"):
            t = int(ops, 16)
            ops = f"{t:X}"
            if self.nm(t):
                note.append(self.nm(t))
        if mn.endswith("call"):
            note.append(f"returns to {a + size:X}")
        return ops, note

    def dis(self, lo, n=None, hi=None):
        """(address, bytes, text, notes)"""
        b = self.img.read(lo, hi - lo + 15 if hi else n * 15)            # an instruction may straddle the end of a range
        if not b:
            raise Fail(f"{lo:X} has no bytes in the file ({self.img.where(lo)})")
        c, end = 0, lo
        for a, sz, mn, ops in self.md.disasm_lite(b, lo):
            if hi and a >= hi:
                return
            o, note = self.deco(a, sz, mn, ops)
            yield a, b[a - lo:a - lo + sz], (mn + " " + o).strip(), note
            end = a + sz
            c += 1
            if n and c >= n:
                return
        if (hi and end < hi) or (n and c < n):
            yield end, b[end - lo:end - lo + 1], "<<< the decoder stops here: this is not code, or the start address is wrong >>>", []

    def boundary(self, r):
        """the start of the instruction that covers r"""
        if self.img.arch != "x86":
            return r & ~3
        f = self.fn(r)
        part = next((p for p in (self.ix.parts(f[0]) if f else []) if p[0] <= r < p[1]), None)
        if not part:
            return r
        last = part[0]
        for a, _, _, _ in self.md.disasm_lite(self.img.read(part[0], min(part[1], r + 16) - part[0]), part[0]):
            if a > r:
                break
            last = a
        return last

    # ------------------------------------------------------------ calls and references
    def calls_from(self, start):
        """{site: (target, kind)} for calls and tail jumps that leave the function, from raw bytes"""
        parts, res = self.ix.parts(start), {}
        for lo, hi in parts:
            for site, t, k, *_ in self.ix.out(lo, hi):
                if k in (CALL, CALLSLOT) or (k in (JMP, JMPSLOT) and not any(x <= t < y for x, y in parts)):
                    res[site] = (t, k)
        return res

    def crosscheck(self, start):
        """(direct calls in raw bytes, {those zword lacks}, {those only zword has})"""
        allraw = self.calls_from(start)
        raw = {s: t for s, (t, k) in allraw.items() if k == CALL}
        z, cut = {}, set()
        for lo, _ in self.ix.parts(start) or [(start, start)]:          # zword treats each part of a split function as its own
            q, k = self.z.callees(lo)
            cut |= k
            for s, t in q.items():
                z.setdefault(s, set()).update(t)
        lack = {s: t for s, t in raw.items() if t not in z.get(s, ()) and t not in cut}
        extra = {s: t for s, t in z.items() if s not in allraw and not any(k in CODE_KINDS and tt in t for _, tt, k, *_ in self.ix.out(s, s + 1))}
        return raw, lack, extra

    def refs(self, r):
        """rows that refer to exactly r (or to the same import), without an import's own thunk"""
        same = self.same(r)
        return sorted((x for t in same for x in self.ix.to(t) if x[1] not in same and x[2] != REL), key=lambda x: x[1])

    def call_sites(self, r):
        """(direct calls and jumps, import-pointer loads, places that take the address)"""
        part = self.ix.parts(r) if self.fn(r) else []
        rows = self.refs(r)
        inside = {x[1] for x in rows if any(lo <= x[1] < hi for lo, hi in part)}
        direct = [x for x in rows if x[2] in CODE_KINDS and (x[2] in (CALL, CALLSLOT) or x[1] not in inside)]
        loads = [x for x in rows if x[2] == READ and x[0] in self.imports]
        taken = [x for x in rows if x[2] in (LEA, IMM, PTR)]
        return direct, loads, taken

    def confirms(self, r, sites):
        """the places among sites where zword, too, sees the address r used: in its own list, or by name in its C for that function"""
        ok = set(sites) & self.z.refs(r, 256)[0]
        a = self.base + r
        want = rf"\b0x0*{a:x}\b"
        if self.img.arch == "mips":                              # zword also writes an address as a name, or as a negative number
            want = rf"\b(?:0x0*|g_){a:x}\b|- 0x0*{(1 << 32) - a:x}\b"
            gp, sets, _ = self.img.gp()
        for site in set(sites) - ok:
            f = self.fn(site)
            if f and f[0] not in self._ctext:
                j = self.z.decompile(f[0], True)
                self._ctext[f[0]] = j.get("pseudocode") or "\n".join(x["text"] for x in j.get("lines", []))
            pat = want
            if self.img.arch == "mips" and (int.from_bytes(self.img.read(site, 4), "little") >> 21) & 31 == 28:
                if sets != 1:                                    # the owner's rule: data reached through gp counts only when gp is set at one place
                    continue
                pat = rf"\bmips_r28 {'-' if a < gp else '[+]'} 0x0*{abs(a - gp):x}\b"
            if f and re.search(pat, self._ctext[f[0]]):
                ok.add(site)
        return ok

    # ------------------------------------------------------------ decompile
    def vectors(self, start):
        """({address: (C text or None, note, feeds logic)}, {address: {condition: meaning}}) for a function's vector instructions"""
        res, flags = {}, {}
        for lo, hi in self.ix.parts(start) if self.img.arch == "x86" else ():
            ins = [x for x in self.md.disasm_lite(self.img.read(lo, hi - lo), lo)]
            to = {int(o, 16) for _, _, m, o in ins if m[0] == "j" and o[:2] == "0x"}
            v = Vectors(self, to)
            for a, sz, mn, ops in ins:
                q = v.line(a, sz, mn, ops)
                if q is not False:
                    res[a] = q
            flags.update(v.flags)
        return res, flags

    def decompile(self, r, raw=False):
        """dict: start, func, lines [(address, text)], answer, vec, logic, blanks"""
        f = self.fn(r)
        start = f[0] if f else r
        j = self.z.decompile(start, bool(f))
        out, vec, logic, blanks, hidden = [], 0, 0, 0, 0
        tr, flags = ({}, {}) if raw else self.vectors(start)
        body = j.get("lines") or [{"text": t} for t in j.get("pseudocode", "").split("\n")]

        def name(m):
            x = int(m[1], 16) - self.base
            if not 0 <= x < self.size:
                return m[0]
            return self.nm(x) or f"{m[0][:m[0].index('_')]}_{x:X}"

        def cond(m):
            q = flags.get(int(m[2], 16) - self.base, {}).get(ALIAS.get(m[1], m[1]))
            return f"{q} /* from {int(m[2], 16) - self.base:X} */" if q else m[0]

        def ptr(m):
            x = int(m[1], 16) - self.base
            return "&" + self.label(x) if 0 <= x < self.size and self.img.sec(x) else m[0]
        for ln in body:
            t, src = ln["text"], ln.get("source")
            sa = int(src["address"], 16) - self.base if src else None
            if "__opaque" in t:
                code = bytes.fromhex(src["bytes"]) if src else b""
                if src and self.img.arch == "mips" and _moves(int.from_bytes(code, "little")):
                    sa, code = sa + 4, bytes(self.img.read(sa + 4, 4))         # zword files the instruction after a jump under the jump: show the one it means
                ins = next(iter(self.md.disasm_lite(code, sa)), None) if src else None
                if ins:
                    o, note = self.deco(*ins)
                    asm = f"{ins[2]} {o}".strip()
                    c, why, feeds = tr.get(sa, (f"asm {{ {asm} }}", ", ".join(note), bool(LOGIC.match(asm))))
                    plain = ppc.maths(self.img, ins[2], ins[3], next((x[1] for x in self.ix.out(sa, sa + 4) if x[2] in (READ, WRITE)), None)) if self.img.arch == "ppc" and not raw else None
                    if plain:                                    # maths on decimal numbers, written from the instruction's own bytes
                        c, why, feeds = plain, "", False
                    whole = t.strip().startswith("__opaque")
                    if c is None and whole:
                        hidden += 1
                        continue
                    if feeds:
                        logic += 1
                        why = (why + "; " if why else "") + "!! RESULT USED BY LOGIC"
                    ind = t[:len(t) - len(t.lstrip())]
                    t = ind + c + (f"   // {why}" if why else "") if whole else OPAQUE.sub(lambda m: f"asm {{ {asm} }}", t)
                    vec += 1
                else:
                    blanks += 1
            t = COND.sub(cond, t)
            t = re.sub(r"\b(?:sub|g)_([0-9a-f]{7,16})\b", name, t)
            t = re.sub(r"\b0x([0-9a-f]{7,16})\b", ptr, t)
            out.append((sa, t))
        seen = sorted({sa for sa, _ in out if sa is not None})
        absent = [(lo, hi) for lo, hi in self.ix.parts(start)[1:] if hi - lo > 16 and not any(lo <= x < hi for x in seen)] if f else []
        return {"start": start, "func": f, "absent": absent, "lines": out, "answer": j, "zstart": self.z.r(j["address"]), "vec": vec, "hidden": hidden, "logic": logic, "blanks": blanks}

    # ------------------------------------------------------------ behaviour
    def emulate(self, start, args):
        if self.img.arch != "x86":                                  # zword's emulator does not run console code
            from . import emu
            return emu.run(self.img, start, args)
        a = []
        for x in args:
            a.append("--arg=" + x)
        return self.z.call("emulate", self.z.a(start), *a)
